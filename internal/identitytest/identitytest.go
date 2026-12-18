// Package identitytest implements a bounded, non-LLM comparison of the same
// read-only HTTP request made as two or more configured identities.
//
// It exists for broken-access-control work: a response that succeeds for one
// identity and fails for another (or two identities receiving the same
// protected object) is a lead that is hard to see from a single authenticated
// session. The package deliberately returns observations, not a vulnerability
// verdict: responses can differ for benign reasons (personalisation, caches,
// feature flags) and only an operator or an agent that understands the intended
// access policy can decide what a difference means.
//
// Every request is GET or HEAD only, goes through a fail-closed project-scope
// check and a DNS-pinned transport (no proxies, redirects never followed), and
// reads a bounded response body. Configured credentials are sent on the request
// and are never included in the result.
package identitytest

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"kestrel/internal/discovery"
	"kestrel/internal/traffic"
)

const (
	// MaxIdentities bounds one comparison.
	MaxIdentities = 4
	// DefaultMaxBodyBytes bounds each response body when Options leaves it zero.
	DefaultMaxBodyBytes = 64 * 1024
	// HardMaxBodyBytes caps an operator-supplied body budget.
	HardMaxBodyBytes = 512 * 1024
	// defaultUserAgent identifies the comparison client.
	defaultUserAgent  = "Kestrel-IdentityTest/1.0"
	maxURLLength      = 4096
	maxPreviewBytes   = 512
	maxLocationBytes  = 1024
	maxErrorBytes     = 256
	maxHeaderCount    = 16
	maxHeaderValueLen = 8192
)

// Observation is a closed vocabulary of machine-observed comparison outcomes.
// None of them is a vulnerability verdict.
const (
	ObservationRequestError      = "request_error"
	ObservationSuccessDiffers    = "success_differs"
	ObservationIdenticalSuccess  = "identical_success"
	ObservationDifferentSuccess  = "different_success_responses"
	ObservationIdenticalFailure  = "identical_failure"
	ObservationDifferentFailures = "different_failure_responses"
)

// Profile is one configured identity. Headers carry the resolved credentials
// (including any Cookie header) and are never copied into Result.
type Profile struct {
	Name    string
	Headers map[string]string
}

// Options configures one comparison run.
type Options struct {
	// ScopeJSON is the project's scope_json document. It must declare at least
	// one target; an empty or malformed scope is refused.
	ScopeJSON string
	// URL is the http/https target to request.
	URL string
	// Method is GET (default) or HEAD.
	Method string
	// Identities are the profiles to compare, between 2 and MaxIdentities.
	Identities []Profile
	// AllowPrivate permits loopback/private targets that are explicitly in the
	// project scope (a local lab). Cloud metadata endpoints stay blocked.
	AllowPrivate bool
	// Timeout bounds each identity's request (default 10s).
	Timeout time.Duration
	// MaxBodyBytes bounds how much of each response body is read and hashed
	// (default 64 KiB, hard cap 512 KiB).
	MaxBodyBytes int
	// Now supplies the observation timestamp for deterministic tests.
	Now func() time.Time
	// WrapTransport optionally wraps the scoped transport (for example with the
	// platform traffic recorder). The wrapped transport is still the DNS-pinned
	// scoped transport underneath.
	WrapTransport func(http.RoundTripper) http.RoundTripper
}

// Observation is the bounded result for one identity. It contains no request
// headers, cookies or configured credential values.
type Observation struct {
	Identity      string `json:"identity"`
	StatusCode    int    `json:"status_code,omitempty"`
	ContentType   string `json:"content_type,omitempty"`
	Location      string `json:"location,omitempty"`
	BodyBytes     int    `json:"body_bytes"`
	BodySHA256    string `json:"body_sha256,omitempty"`
	BodyTruncated bool   `json:"body_truncated,omitempty"`
	BodyPreview   string `json:"body_preview,omitempty"`
	DurationMS    int64  `json:"duration_ms"`
	Error         string `json:"error,omitempty"`
}

// Comparison summarizes the observed responses. It is descriptive only; the
// observation vocabulary deliberately says nothing about exploitability.
type Comparison struct {
	Observation          string   `json:"observation"`
	StatusEqual          bool     `json:"status_equal"`
	BodySHA256Equal      bool     `json:"body_sha256_equal"`
	SuccessIdentities    []string `json:"success_identities"`
	NonSuccessIdentities []string `json:"non_success_identities"`
	ErrorIdentities      []string `json:"error_identities,omitempty"`
}

// Result is the bounded output of one comparison.
type Result struct {
	URL        string        `json:"url"`
	Method     string        `json:"method"`
	ObservedAt time.Time     `json:"observed_at"`
	Identities []Observation `json:"identities"`
	Comparison Comparison    `json:"comparison"`
	Notes      []string      `json:"notes"`
}

// Compare sends one read-only request per identity under the project scope and
// returns bounded response metadata plus a descriptive comparison.
func Compare(ctx context.Context, opts Options) (*Result, error) {
	method := strings.ToUpper(strings.TrimSpace(opts.Method))
	if method == "" {
		method = http.MethodGet
	}
	if method != http.MethodGet && method != http.MethodHead {
		return nil, fmt.Errorf("method %q is not allowed: identity comparison is read-only (GET or HEAD only)", method)
	}
	if len(opts.Identities) < 2 {
		return nil, fmt.Errorf("at least two identities are required for a comparison")
	}
	if len(opts.Identities) > MaxIdentities {
		return nil, fmt.Errorf("at most %d identities are allowed per comparison", MaxIdentities)
	}
	profiles, err := normalizeProfiles(opts.Identities)
	if err != nil {
		return nil, err
	}

	rawURL := strings.TrimSpace(opts.URL)
	if rawURL == "" {
		return nil, fmt.Errorf("url is required")
	}
	if len(rawURL) > maxURLLength {
		return nil, fmt.Errorf("url exceeds %d bytes", maxURLLength)
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Host == "" {
		return nil, fmt.Errorf("url must be an absolute http or https URL")
	}
	if parsed.User != nil {
		return nil, fmt.Errorf("url must not contain userinfo credentials; configure an identity profile instead")
	}
	if s := strings.ToLower(parsed.Scheme); s != "http" && s != "https" {
		return nil, fmt.Errorf("url scheme %q is not http or https", parsed.Scheme)
	}
	redactedURL, _ := boundRedacted(rawURL, maxURLLength)

	scope, err := discovery.ParseScope(opts.ScopeJSON)
	if err != nil {
		return nil, fmt.Errorf("identity comparison refused: %w", err)
	}
	checked, err := scope.CheckURL(ctx, rawURL, opts.AllowPrivate)
	if err != nil {
		msg := strings.ReplaceAll(err.Error(), "discovery.allow_private", "identity_testing.allow_private")
		return nil, fmt.Errorf("identity comparison refused: %s", msg)
	}

	maxBody := opts.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = DefaultMaxBodyBytes
	}
	if maxBody > HardMaxBodyBytes {
		maxBody = HardMaxBodyBytes
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}

	transport := newScopedTransport(scope, opts.AllowPrivate, timeout)
	var roundTripper http.RoundTripper = transport
	if opts.WrapTransport != nil {
		roundTripper = opts.WrapTransport(transport)
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: roundTripper,
		Timeout:   timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	result := &Result{
		URL:        redactedURL,
		Method:     method,
		ObservedAt: now().UTC(),
		Identities: make([]Observation, 0, len(profiles)),
	}
	for _, profile := range profiles {
		result.Identities = append(result.Identities, runOne(ctx, client, method, checked.String(), rawURL, redactedURL, profile, maxBody))
	}
	result.Comparison = compareObservations(result.Identities)
	result.Notes = notesFor(result.Identities, maxBody)
	return result, nil
}

func normalizeProfiles(in []Profile) ([]Profile, error) {
	seen := make(map[string]bool, len(in))
	out := make([]Profile, 0, len(in))
	for _, p := range in {
		name := strings.TrimSpace(p.Name)
		if name == "" {
			return nil, fmt.Errorf("identity profile name is required")
		}
		if len(name) > 64 {
			return nil, fmt.Errorf("identity profile name %q exceeds 64 bytes", name)
		}
		for _, r := range name {
			if !(r == '-' || r == '_' || r == '.' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')) {
				return nil, fmt.Errorf("identity profile name %q contains unsupported characters", name)
			}
		}
		if seen[name] {
			return nil, fmt.Errorf("identity %q was requested more than once", name)
		}
		seen[name] = true
		headers, err := normalizeHeaders(p.Headers)
		if err != nil {
			return nil, fmt.Errorf("identity %q: %w", name, err)
		}
		out = append(out, Profile{Name: name, Headers: headers})
	}
	return out, nil
}

// blockedRequestHeaders are connection-level or body-length headers a profile
// must not set; they are managed by the HTTP client itself.
var blockedRequestHeaders = map[string]bool{
	"host":                true,
	"content-length":      true,
	"transfer-encoding":   true,
	"connection":          true,
	"proxy-connection":    true,
	"proxy-authorization": true,
	"upgrade":             true,
	"te":                  true,
	"trailer":             true,
	"expect":              true,
}

func normalizeHeaders(in map[string]string) (map[string]string, error) {
	if len(in) > maxHeaderCount {
		return nil, fmt.Errorf("at most %d headers are allowed per identity", maxHeaderCount)
	}
	out := make(map[string]string, len(in))
	seen := make(map[string]bool, len(in))
	for k, v := range in {
		name := strings.TrimSpace(k)
		if name == "" {
			return nil, fmt.Errorf("header name is empty")
		}
		for _, r := range name {
			if r <= ' ' || r == ':' || r == 0x7f {
				return nil, fmt.Errorf("header name %q is invalid", k)
			}
		}
		lower := strings.ToLower(name)
		if blockedRequestHeaders[lower] {
			return nil, fmt.Errorf("header %q is not allowed in an identity profile", name)
		}
		if strings.ContainsAny(v, "\r\n\x00") {
			return nil, fmt.Errorf("header %q contains a line break or NUL byte", name)
		}
		if len(v) > maxHeaderValueLen {
			return nil, fmt.Errorf("header %q exceeds %d bytes", name, maxHeaderValueLen)
		}
		canonical := http.CanonicalHeaderKey(name)
		if seen[canonical] {
			return nil, fmt.Errorf("header %q is set more than once", canonical)
		}
		seen[canonical] = true
		out[canonical] = v
	}
	return out, nil
}

func newScopedTransport(scope *discovery.Scope, allowPrivate bool, timeout time.Duration) *http.Transport {
	dialTimeout := timeout
	if dialTimeout <= 0 || dialTimeout > 10*time.Second {
		dialTimeout = 10 * time.Second
	}
	dialer := &net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}
	return &http.Transport{
		// Never honor environment proxies: a proxy could bypass the destination
		// checks below.
		Proxy:               nil,
		ForceAttemptHTTP2:   false,
		DisableKeepAlives:   true,
		MaxIdleConns:        1,
		TLSHandshakeTimeout: dialTimeout,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			host = strings.ToLower(strings.Trim(host, "[]"))
			ips, err := resolveHostIPs(ctx, host)
			if err != nil {
				return nil, err
			}
			if err := scope.CheckResolvedHost(host, ips, allowPrivate); err != nil {
				return nil, err
			}
			// Dial the validated address directly so a DNS rebind between the
			// request-level check and the socket connect cannot redirect us.
			return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].String(), port))
		},
	}
}

func resolveHostIPs(ctx context.Context, host string) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("resolve host %q: %w", host, err)
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("host %q did not resolve to any address", host)
	}
	out := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, a.IP)
	}
	return out, nil
}

func runOne(ctx context.Context, client *http.Client, method, requestURL, rawURL, redactedURL string, profile Profile, maxBody int) Observation {
	obs := Observation{Identity: profile.Name}
	start := time.Now()
	reqCtx, cancel := context.WithTimeout(ctx, client.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, method, requestURL, nil)
	if err != nil {
		obs.Error = boundError(fmt.Sprintf("build request: %v", err), rawURL, redactedURL)
		return obs
	}
	req.Header.Set("User-Agent", defaultUserAgent)
	req.Header.Set("Accept", "*/*")
	for k, v := range profile.Headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		obs.Error = boundError(fmt.Sprintf("request failed: %v", err), rawURL, redactedURL)
		obs.DurationMS = time.Since(start).Milliseconds()
		return obs
	}
	defer resp.Body.Close()
	obs.StatusCode = resp.StatusCode
	obs.ContentType = clip(strings.TrimSpace(resp.Header.Get("Content-Type")), 128)
	if loc := strings.TrimSpace(resp.Header.Get("Location")); loc != "" {
		obs.Location, _ = boundRedacted(loc, maxLocationBytes)
	}

	body, truncated, readErr := readLimitedBody(resp.Body, maxBody)
	obs.BodyBytes = len(body)
	sum := sha256.Sum256(body)
	obs.BodySHA256 = hex.EncodeToString(sum[:])
	obs.BodyTruncated = truncated
	if readErr != nil {
		obs.Error = boundError(fmt.Sprintf("read response: %v", readErr), rawURL, redactedURL)
	}
	if method != http.MethodHead && isTextualContentType(obs.ContentType, body) {
		obs.BodyPreview = previewBody(body)
	}
	obs.DurationMS = time.Since(start).Milliseconds()
	return obs
}

func readLimitedBody(r io.Reader, max int) (body []byte, truncated bool, err error) {
	if max <= 0 {
		max = DefaultMaxBodyBytes
	}
	if max > HardMaxBodyBytes {
		max = HardMaxBodyBytes
	}
	data, err := io.ReadAll(io.LimitReader(r, int64(max)+1))
	if len(data) > max {
		return data[:max], true, err
	}
	return data, false, err
}

func compareObservations(obs []Observation) Comparison {
	comp := Comparison{
		SuccessIdentities:    make([]string, 0, len(obs)),
		NonSuccessIdentities: make([]string, 0, len(obs)),
		ErrorIdentities:      make([]string, 0),
	}
	statusEqual := true
	hashEqual := true
	firstStatus := 0
	firstHash := ""
	allSuccess := true
	anySuccess := false
	anyError := false
	for i, o := range obs {
		if o.Error != "" {
			anyError = true
			comp.ErrorIdentities = append(comp.ErrorIdentities, o.Identity)
		}
		if o.StatusCode >= 200 && o.StatusCode < 300 {
			comp.SuccessIdentities = append(comp.SuccessIdentities, o.Identity)
			anySuccess = true
		} else {
			comp.NonSuccessIdentities = append(comp.NonSuccessIdentities, o.Identity)
			allSuccess = false
		}
		if i == 0 {
			firstStatus = o.StatusCode
			firstHash = o.BodySHA256
		} else {
			if o.StatusCode != firstStatus {
				statusEqual = false
			}
			if o.BodySHA256 != firstHash {
				hashEqual = false
			}
		}
	}
	comp.StatusEqual = statusEqual && !anyError
	comp.BodySHA256Equal = hashEqual && !anyError

	switch {
	case anyError:
		comp.Observation = ObservationRequestError
	case anySuccess && !allSuccess:
		comp.Observation = ObservationSuccessDiffers
	case allSuccess && comp.StatusEqual && comp.BodySHA256Equal:
		comp.Observation = ObservationIdenticalSuccess
	case allSuccess:
		comp.Observation = ObservationDifferentSuccess
	case comp.StatusEqual && comp.BodySHA256Equal:
		comp.Observation = ObservationIdenticalFailure
	default:
		comp.Observation = ObservationDifferentFailures
	}
	return comp
}

func notesFor(obs []Observation, maxBody int) []string {
	notes := []string{
		"Machine-observed response comparison only: identical or differing responses are leads, not proof of an authorization defect. Confirm ownership and intended access policy before recording a finding.",
		fmt.Sprintf("Only the first %d bytes of each response body are read and hashed; request headers, cookies, credentials and hashes of credentials are never returned.", maxBody),
	}
	truncated := false
	for _, o := range obs {
		if o.BodyTruncated {
			truncated = true
			break
		}
	}
	if truncated {
		notes = append(notes, "At least one response body was truncated at the body budget, so body_sha256 compares only the captured prefix.")
	}
	return notes
}

func isTextualContentType(contentType string, body []byte) bool {
	mediaType := ""
	if contentType != "" {
		if parsed, _, err := mime.ParseMediaType(contentType); err == nil {
			mediaType = strings.ToLower(parsed)
		} else {
			mediaType = strings.ToLower(strings.TrimSpace(strings.Split(contentType, ";")[0]))
		}
	}
	if mediaType == "" {
		// Sniff a short prefix only when the server omitted Content-Type.
		return looksTextual(body)
	}
	if strings.HasPrefix(mediaType, "text/") {
		return true
	}
	for _, needle := range []string{"json", "xml", "javascript", "x-www-form-urlencoded", "yaml"} {
		if strings.Contains(mediaType, needle) {
			return true
		}
	}
	return false
}

func looksTextual(body []byte) bool {
	if len(body) == 0 {
		return true
	}
	sample := body
	if len(sample) > 128 {
		sample = sample[:128]
	}
	for _, b := range sample {
		if b == 0 || (b < 0x09) || (b > 0x0d && b < 0x20) {
			return false
		}
	}
	return true
}

func previewBody(body []byte) string {
	if len(body) == 0 {
		return ""
	}
	s := string(body)
	if len(s) > maxPreviewBytes {
		s = s[:maxPreviewBytes]
	}
	s = strings.ToValidUTF8(s, "\uFFFD")
	// Strip control characters except newline, carriage return and tab; the
	// preview is for a reader/agent, not a binary transfer.
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteRune(r)
		case r < 0x20 || r == 0x7f:
			b.WriteRune(' ')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func boundError(msg, rawURL, redactedURL string) string {
	if rawURL != "" && redactedURL != "" && rawURL != redactedURL {
		msg = strings.ReplaceAll(msg, rawURL, redactedURL)
	}
	return clip(msg, maxErrorBytes)
}

func boundRedacted(raw string, limit int) (string, bool) {
	if raw == "" {
		return "", false
	}
	redacted := traffic.RedactURL(raw)
	if len(redacted) > limit {
		// Avoid splitting a multi-byte rune at the boundary.
		cut := limit
		for cut > 0 && !utf8.RuneStart(redacted[cut]) {
			cut--
		}
		return redacted[:cut], true
	}
	return redacted, false
}

func clip(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	cut := limit
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

// sortedProfileNames is a small helper for deterministic messages and tests.
func sortedProfileNames(profiles []Profile) []string {
	names := make([]string, 0, len(profiles))
	for _, p := range profiles {
		names = append(names, p.Name)
	}
	sort.Strings(names)
	return names
}

// JSONPreview returns the compact JSON encoding of the result without
// configured credentials. It exists so callers and tests can assert that no
// header values are present in the serialized form.
func (r *Result) JSONPreview() string {
	if r == nil {
		return ""
	}
	data, _ := json.Marshal(r)
	return string(data)
}
