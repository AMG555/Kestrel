package verify

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ProbeRequest is a single outbound HTTP probe.
type ProbeRequest struct {
	Method string
	URL    string
	Header map[string]string
	Body   string
}

// ProbeResponse is the observed result of a probe.
type ProbeResponse struct {
	StatusCode  int
	Body        string
	ContentType string
	Duration    time.Duration
}

// Prober performs an HTTP probe. It is an interface so checks can be tested
// without a network.
type Prober interface {
	Do(ctx context.Context, req ProbeRequest) (ProbeResponse, error)
}

// HTTPProber is the default Prober, backed by net/http.
type HTTPProber struct {
	Client *http.Client
	// MaxBody caps how much of a response body is read.
	MaxBody int64
}

// NewHTTPProber returns a Prober with a sane default timeout.
func NewHTTPProber(timeout time.Duration) *HTTPProber {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	return &HTTPProber{Client: &http.Client{Timeout: timeout}, MaxBody: 1 << 20}
}

func (p *HTTPProber) Do(ctx context.Context, req ProbeRequest) (ProbeResponse, error) {
	client := p.Client
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	maxBody := p.MaxBody
	if maxBody <= 0 {
		maxBody = 1 << 20
	}

	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = http.MethodGet
	}
	var body io.Reader
	if req.Body != "" {
		body = strings.NewReader(req.Body)
	}
	httpReq, err := http.NewRequestWithContext(ctx, method, req.URL, body)
	if err != nil {
		return ProbeResponse{}, err
	}
	for k, v := range req.Header {
		httpReq.Header.Set(k, v)
	}

	start := time.Now()
	resp, err := client.Do(httpReq)
	if err != nil {
		return ProbeResponse{}, err
	}
	defer resp.Body.Close()
	data, readErr := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	duration := time.Since(start)
	if readErr != nil {
		return ProbeResponse{}, readErr
	}
	return ProbeResponse{
		StatusCode:  resp.StatusCode,
		Body:        string(data),
		ContentType: resp.Header.Get("Content-Type"),
		Duration:    duration,
	}, nil
}

// probeParam is the query parameter used when a candidate URL has no explicit
// {PAYLOAD} placeholder.
const probeParam = "kestrel_probe"

// payloadPlaceholder is substituted in a candidate URL with the check payload.
const payloadPlaceholder = "{PAYLOAD}"

// injectPayload places payload into the candidate URL, replacing the
// {PAYLOAD} placeholder when present or appending it as kestrel_probe otherwise.
func injectPayload(rawURL, payload string) (string, error) {
	if strings.Contains(rawURL, payloadPlaceholder) {
		return strings.ReplaceAll(rawURL, payloadPlaceholder, url.QueryEscape(payload)), nil
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", fmt.Errorf("invalid candidate URL: %w", err)
	}
	q := u.Query()
	q.Set(probeParam, payload)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// probeCandidate issues one probe for a candidate with the given payload.
func probeCandidate(ctx context.Context, p Prober, c Candidate, payload, body string) (ProbeResponse, error) {
	u, err := injectPayload(c.URL, payload)
	if err != nil {
		return ProbeResponse{}, err
	}
	return p.Do(ctx, ProbeRequest{Method: c.Method, URL: u, Header: c.Header, Body: body})
}
