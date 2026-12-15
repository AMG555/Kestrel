// Package traffic records the outbound HTTP exchanges the platform itself
// makes — the requests and responses behind a probe, a feed fetch, a webhook
// delivery or a knowledge lookup — so an operator can see what Kestrel actually
// sent and got back, search a run's traffic, replay a request, and export the
// log as HAR. It is the platform's own receipt: it does not intercept a target
// tool's sockets (those are governed by the egress guard and the politeness
// governor), it records the requests the process makes through its shared
// HTTP transport.
//
// The recorder is an opt-in http.RoundTripper: with the feature off no wrapper
// is installed and nothing changes. When it is on, sensitive request and
// response headers are redacted, bodies are bounded, and excluded hosts are
// never captured, so the log can be enabled without turning it into a
// credential dump. Bodies are stored with their SHA-256 content address, so a
// recorded exchange can be re-verified at read or export time.
package traffic

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// Redacted is the placeholder written in place of a sensitive header or query
// value. It is a fixed token (not an empty string) so a reader can tell a
// deliberately-hidden value from one the target did not send.
const Redacted = "[REDACTED]"

// sensitiveHeaders are request/response header names whose values are never
// stored. The list is matched case-insensitively and covers the credentials and
// session tokens a platform-owned client is most likely to carry.
var sensitiveHeaders = map[string]bool{
	"authorization":       true,
	"proxy-authorization": true,
	"cookie":              true,
	"set-cookie":          true,
	"x-api-key":           true,
	"api-key":             true,
	"x-auth-token":        true,
	"x-access-token":      true,
	"x-session-token":     true,
	"x-csrf-token":        true,
	"private-token":       true,
}

// sensitiveQueryKeys are query-string parameter names whose values are redacted
// in a stored URL, so a token passed in the query is not persisted in the clear.
var sensitiveQueryKeys = map[string]bool{
	"token":         true,
	"access_token":  true,
	"api_key":       true,
	"apikey":        true,
	"key":           true,
	"secret":        true,
	"password":      true,
	"passwd":        true,
	"signature":     true,
	"sig":           true,
	"auth":          true,
	"session":       true,
	"sessionid":     true,
	"csrf":          true,
	"code":          true,
	"client_secret": true,
}

// Exchange is one recorded request/response pair. Headers are redacted, bodies
// are bounded by the recorder's capture limit, and each body carries the
// SHA-256 of the *stored* bytes so a later reader can re-verify it.
type Exchange struct {
	ID         string    `json:"id"`
	CreatedAt  time.Time `json:"created_at"`
	Method     string    `json:"method"`
	URL        string    `json:"url"`
	Host       string    `json:"host"`
	Scheme     string    `json:"scheme"`
	Status     int       `json:"status"`
	DurationMS int64     `json:"duration_ms"`

	RequestHeaders  http.Header `json:"request_headers,omitempty"`
	ResponseHeaders http.Header `json:"response_headers,omitempty"`

	RequestBody      string `json:"request_body,omitempty"`
	RequestBodySHA   string `json:"request_body_sha256,omitempty"`
	RequestBodySize  int64  `json:"request_body_size"`
	ResponseBody     string `json:"response_body,omitempty"`
	ResponseBodySHA  string `json:"response_body_sha256,omitempty"`
	ResponseBodySize int64  `json:"response_body_size"`

	// Error is the transport-level error when no response was received.
	Error string `json:"error,omitempty"`
	// Source names what made the request (a component or tool), when known.
	Source string `json:"source,omitempty"`
	// ReplayedFrom is the id of the exchange this one re-issued, when it is a
	// replay.
	ReplayedFrom string `json:"replayed_from,omitempty"`
}

// Filter selects exchanges for List. A zero Filter matches everything, newest
// first.
type Filter struct {
	Host         string
	Method       string
	Status       int
	URLContains  string
	BodyContains string
	Source       string
	Since        time.Time
	Limit        int
	Offset       int
}

// Matches reports whether e satisfies the filter. It is the one place the
// filter semantics live, so a store backend and an in-memory backend cannot
// disagree about what a filter means.
func (f Filter) Matches(e *Exchange) bool {
	if e == nil {
		return false
	}
	if h := strings.TrimSpace(f.Host); h != "" && !strings.EqualFold(e.Host, h) {
		return false
	}
	if m := strings.TrimSpace(f.Method); m != "" && !strings.EqualFold(e.Method, m) {
		return false
	}
	if f.Status != 0 && e.Status != f.Status {
		return false
	}
	if s := strings.TrimSpace(f.Source); s != "" && !strings.EqualFold(e.Source, s) {
		return false
	}
	if !f.Since.IsZero() && e.CreatedAt.Before(f.Since) {
		return false
	}
	if u := strings.TrimSpace(f.URLContains); u != "" && !strings.Contains(strings.ToLower(e.URL), strings.ToLower(u)) {
		return false
	}
	if b := strings.TrimSpace(f.BodyContains); b != "" && !bodyContains(e, b) {
		return false
	}
	return true
}

func bodyContains(e *Exchange, needle string) bool {
	n := strings.ToLower(needle)
	return strings.Contains(strings.ToLower(e.RequestBody), n) ||
		strings.Contains(strings.ToLower(e.ResponseBody), n)
}

// RedactHeaders returns a copy of h with sensitive values masked. A nil or empty
// header is returned unchanged (as nil), so an exchange with no headers carries
// no empty map.
func RedactHeaders(h http.Header) http.Header {
	if len(h) == 0 {
		return nil
	}
	out := make(http.Header, len(h))
	for name, values := range h {
		lower := strings.ToLower(name)
		if sensitiveHeaders[lower] {
			out[name] = []string{Redacted}
			continue
		}
		cp := make([]string, len(values))
		copy(cp, values)
		out[name] = cp
	}
	return out
}

// RedactURL returns the URL with userinfo removed and any sensitive query value
// masked, so a credential passed in a URL never lands in the log.
func RedactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	if u.User != nil {
		u.User = url.User(Redacted)
	}
	q := u.Query()
	changed := false
	for k := range q {
		if sensitiveQueryKeys[strings.ToLower(k)] {
			q.Set(k, Redacted)
			changed = true
		}
	}
	if changed {
		u.RawQuery = q.Encode()
	}
	return u.String()
}

// BodySHA256 returns the hex SHA-256 of body, or "" for an empty body. It is the
// content address recorded alongside a stored body.
func BodySHA256(body string) string {
	if body == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(body))
	return hex.EncodeToString(sum[:])
}

// SortByCreatedDesc orders exchanges newest-first, with a stable tie-break on
// id so two exchanges recorded in the same instant keep a deterministic order.
func SortByCreatedDesc(exchanges []*Exchange) {
	sort.SliceStable(exchanges, func(i, j int) bool {
		if exchanges[i].CreatedAt.Equal(exchanges[j].CreatedAt) {
			return exchanges[i].ID > exchanges[j].ID
		}
		return exchanges[i].CreatedAt.After(exchanges[j].CreatedAt)
	})
}
