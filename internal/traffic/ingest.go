package traffic

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
)

// Bounds for the authenticated ingest API. A caller may label a batch with its
// source (for example "browser") and submit already-observed request/response
// pairs, but every item is validated, redacted and clipped before it reaches
// the store. The request itself is bounded by MaxIngestRequestBytes so a single
// POST cannot exhaust memory; each body is clipped to MaxIngestBodyBytes and
// the original byte count is retained.
const (
	MaxIngestBatch        = 100
	MaxIngestBodyBytes    = 256 * 1024
	MaxIngestRequestBytes = 2 * 1024 * 1024
	MaxIngestSourceLen    = 64
	MaxIngestURLLen       = 8192
	MaxIngestMethodLen    = 16
	MaxIngestHeaderCount  = 128
	MaxIngestHeaderBytes  = 16 * 1024
	MaxIngestErrorLen     = 4096
)

// IngestRequest is the JSON payload accepted by POST /api/traffic/ingest.
type IngestRequest struct {
	Source    string           `json:"source"`
	Exchanges []IngestExchange `json:"exchanges"`
}

// IngestHeaders decodes HTTP headers from either a string value or an array of
// string values per header name, which is what browser extensions and generic
// HAR exporters tend to emit.
type IngestHeaders map[string][]string

// UnmarshalJSON implements json.Unmarshaler.
func (h *IngestHeaders) UnmarshalJSON(raw []byte) error {
	if len(bytes.TrimSpace(raw)) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		*h = nil
		return nil
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return fmt.Errorf("headers must be an object")
	}
	out := make(IngestHeaders, len(obj))
	for name, value := range obj {
		name = strings.TrimSpace(name)
		if name == "" {
			return fmt.Errorf("header name must not be empty")
		}
		var single string
		if err := json.Unmarshal(value, &single); err == nil {
			out[name] = []string{single}
			continue
		}
		var many []string
		if err := json.Unmarshal(value, &many); err == nil {
			out[name] = many
			continue
		}
		return fmt.Errorf("header %q must be a string or string array", name)
	}
	*h = out
	return nil
}

// IngestExchange is one observed request/response pair submitted by an
// authenticated caller. Server-derived fields such as id, host, scheme and body
// hashes are never accepted from the payload.
type IngestExchange struct {
	Method          string        `json:"method"`
	URL             string        `json:"url"`
	Status          int           `json:"status"`
	DurationMS      int64         `json:"duration_ms"`
	RequestHeaders  IngestHeaders `json:"request_headers,omitempty"`
	ResponseHeaders IngestHeaders `json:"response_headers,omitempty"`
	RequestBody     string        `json:"request_body,omitempty"`
	ResponseBody    string        `json:"response_body,omitempty"`
	Error           string        `json:"error,omitempty"`
	CreatedAt       string        `json:"created_at,omitempty"`
}

// NormalizeIngest validates and normalizes a batch into bounded, redacted
// exchanges. It is deterministic and performs no I/O. Every source exchange is
// checked before anything is returned so a malformed item rejects the batch
// rather than partially writing it.
func NormalizeIngest(req IngestRequest, now time.Time) (string, []*Exchange, error) {
	source := strings.TrimSpace(req.Source)
	if source == "" {
		source = "ingest"
	}
	if len(source) > MaxIngestSourceLen || !validIngestSource(source) {
		return "", nil, fmt.Errorf("source must be 1-%d characters of letters, digits, '.', '_' or '-'", MaxIngestSourceLen)
	}
	if len(req.Exchanges) == 0 {
		return "", nil, fmt.Errorf("exchanges must contain at least one item")
	}
	if len(req.Exchanges) > MaxIngestBatch {
		return "", nil, fmt.Errorf("at most %d exchanges are allowed per ingest", MaxIngestBatch)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	out := make([]*Exchange, 0, len(req.Exchanges))
	for i, in := range req.Exchanges {
		ex, err := normalizeIngestExchange(in, source, now)
		if err != nil {
			return "", nil, fmt.Errorf("exchanges[%d]: %w", i, err)
		}
		out = append(out, ex)
	}
	return source, out, nil
}

func normalizeIngestExchange(in IngestExchange, source string, now time.Time) (*Exchange, error) {
	method := strings.ToUpper(strings.TrimSpace(in.Method))
	if method == "" {
		return nil, fmt.Errorf("method is required")
	}
	if len(method) > MaxIngestMethodLen || !isHTTPToken(method) {
		return nil, fmt.Errorf("method is invalid")
	}
	rawURL := strings.TrimSpace(in.URL)
	if rawURL == "" {
		return nil, fmt.Errorf("url is required")
	}
	if len(rawURL) > MaxIngestURLLen {
		return nil, fmt.Errorf("url exceeds %d characters", MaxIngestURLLen)
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("url is invalid")
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("url scheme must be http or https")
	}
	host := strings.ToLower(strings.TrimSpace(parsed.Hostname()))
	if host == "" {
		return nil, fmt.Errorf("url host is required")
	}
	if in.Status < 0 || in.Status > 999 {
		return nil, fmt.Errorf("status must be between 0 and 999")
	}
	if in.DurationMS < 0 {
		return nil, fmt.Errorf("duration_ms must not be negative")
	}
	if in.DurationMS > int64(24*time.Hour/time.Millisecond) {
		return nil, fmt.Errorf("duration_ms is out of range")
	}
	reqHeaders, err := normalizeIngestHeaders(in.RequestHeaders, "request_headers")
	if err != nil {
		return nil, err
	}
	respHeaders, err := normalizeIngestHeaders(in.ResponseHeaders, "response_headers")
	if err != nil {
		return nil, err
	}
	createdAt := now
	if raw := strings.TrimSpace(in.CreatedAt); raw != "" {
		t, parseErr := time.Parse(time.RFC3339Nano, raw)
		if parseErr != nil {
			return nil, fmt.Errorf("created_at must be RFC3339")
		}
		createdAt = t.UTC()
	}
	reqBody, reqSize := clipIngestBody(in.RequestBody)
	respBody, respSize := clipIngestBody(in.ResponseBody)
	errText := strings.TrimSpace(in.Error)
	if len(errText) > MaxIngestErrorLen {
		errText = errText[:MaxIngestErrorLen]
	}

	return &Exchange{
		ID:               uuid.NewString(),
		CreatedAt:        createdAt,
		Method:           method,
		URL:              RedactURL(parsed.String()),
		Host:             host,
		Scheme:           scheme,
		Status:           in.Status,
		DurationMS:       in.DurationMS,
		RequestHeaders:   RedactHeaders(reqHeaders),
		ResponseHeaders:  RedactHeaders(respHeaders),
		RequestBody:      reqBody,
		RequestBodySHA:   BodySHA256(reqBody),
		RequestBodySize:  reqSize,
		ResponseBody:     respBody,
		ResponseBodySHA:  BodySHA256(respBody),
		ResponseBodySize: respSize,
		Error:            errText,
		Source:           source,
	}, nil
}

func normalizeIngestHeaders(in IngestHeaders, field string) (http.Header, error) {
	if len(in) == 0 {
		return nil, nil
	}
	if len(in) > MaxIngestHeaderCount {
		return nil, fmt.Errorf("%s exceeds %d headers", field, MaxIngestHeaderCount)
	}
	out := make(http.Header, len(in))
	total := 0
	for name, values := range in {
		name = strings.TrimSpace(name)
		if name == "" || !validHeaderName(name) {
			return nil, fmt.Errorf("%s contains an invalid header name", field)
		}
		if len(values) > 32 {
			return nil, fmt.Errorf("%s header %q has too many values", field, name)
		}
		clean := make([]string, 0, len(values))
		for _, value := range values {
			value = strings.TrimSpace(value)
			total += len(name) + len(value)
			if total > MaxIngestHeaderBytes {
				return nil, fmt.Errorf("%s exceeds %d bytes", field, MaxIngestHeaderBytes)
			}
			clean = append(clean, value)
		}
		key := http.CanonicalHeaderKey(name)
		out[key] = append(out[key], clean...)
	}
	return out, nil
}

func validIngestSource(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			continue
		}
		return false
	}
	return true
}

func isHTTPToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			continue
		}
		switch c {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
			continue
		}
		return false
	}
	return true
}

func validHeaderName(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 0x20 || c >= 0x7f {
			return false
		}
		switch c {
		case '(', ')', '<', '>', '@', ',', ';', ':', '\\', '"', '/', '[', ']', '?', '=', '{', '}':
			return false
		}
	}
	return true
}

// clipIngestBody clips a submitted body to MaxIngestBodyBytes without cutting a
// UTF-8 rune in half, and returns the stored text plus the original byte size.
func clipIngestBody(body string) (string, int64) {
	size := int64(len(body))
	if len(body) <= MaxIngestBodyBytes {
		return body, size
	}
	cut := MaxIngestBodyBytes
	for cut > 0 && !utf8.RuneStart(body[cut]) {
		cut--
	}
	return body[:cut], size
}
