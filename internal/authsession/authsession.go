// Package authsession performs one real login against a target and persists the
// resulting cookie session so a later run can prove it is still authenticated.
//
// It is deliberately small and generic: a login is a single HTTP request whose
// method, body fields, headers and success predicate the operator supplies, and
// the only state it keeps is the response's cookies. Credentials are never
// written to the session file — only cookies are — and a session file is
// written 0600. Validation re-issues one request with the saved cookies and
// checks the same kind of predicate, so "am I still logged in?" is answered by
// an observed response, not by a stored claim.
package authsession

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"kestrel/internal/atomicfile"
	"kestrel/internal/toolguard"
)

// SessionVersion is the on-disk session schema version.
const SessionVersion = 1

// userAgent identifies the login/validation client.
const userAgent = "Kestrel-AuthSession/1"

// maxBodyRead caps how much of a response body is read while looking for the
// success marker, so an enormous page cannot exhaust memory.
const maxBodyRead = 1 << 20

// defaultTimeout bounds one login or validation request.
const defaultTimeout = 20 * time.Second

// Field is one ordered request-body field.
type Field struct {
	Name  string
	Value string
}

// Header is one ordered request header.
type Header struct {
	Name  string
	Value string
}

// Flow describes the login request to perform.
type Flow struct {
	// URL is the login endpoint; it must be absolute.
	URL string
	// Method is GET or POST (default POST).
	Method string
	// Fields are the request-body fields, sent form-encoded or as JSON.
	Fields []Field
	// JSON sends the fields as an application/json object instead of a form.
	JSON bool
	// Headers are added to the request (for example, a CSRF token).
	Headers []Header
	// SuccessStatus, SuccessContains and SuccessURLPrefix are the success
	// predicates, applied to the final response. When none is set, a 2xx/3xx
	// final status is taken as success.
	SuccessStatus    int
	SuccessContains  string
	SuccessURLPrefix string
	// NoRedirect stops at the first response instead of following redirects.
	NoRedirect bool
	// Insecure skips TLS certificate verification (explicit operator opt-in).
	Insecure bool
	// Timeout bounds the request; zero means 20s.
	Timeout time.Duration
}

// Check describes the request used to prove a saved session is still valid.
type Check struct {
	URL              string
	Method           string
	Headers          []Header
	SuccessStatus    int
	SuccessContains  string
	SuccessURLPrefix string
	Insecure         bool
	Timeout          time.Duration
}

// SavedCookie is one persisted cookie. It keeps the attributes that decide
// whether the cookie is sent again, and nothing else.
type SavedCookie struct {
	Name     string    `json:"name"`
	Value    string    `json:"value"`
	Domain   string    `json:"domain,omitempty"`
	Path     string    `json:"path,omitempty"`
	Expires  time.Time `json:"expires,omitempty"`
	Secure   bool      `json:"secure,omitempty"`
	HTTPOnly bool      `json:"http_only,omitempty"`
}

// Session is the persisted result of a login.
type Session struct {
	Version   int           `json:"version"`
	CreatedAt time.Time     `json:"created_at"`
	LoginURL  string        `json:"login_url"`
	FinalURL  string        `json:"final_url,omitempty"`
	Cookies   []SavedCookie `json:"cookies"`
}

// Verdict is the outcome of validating a session.
type Verdict struct {
	OK          bool   `json:"ok"`
	Status      string `json:"status"`
	Reason      string `json:"reason"`
	StatusCode  int    `json:"status_code,omitempty"`
	FinalURL    string `json:"final_url,omitempty"`
	CookiesSent int    `json:"cookies_sent"`
}

// Login performs the login request and returns the captured session. A login
// that meets the success predicate but sets no cookies is still returned (some
// flows authenticate without a cookie); validating such a session is the
// caller's decision.
func Login(ctx context.Context, flow Flow) (*Session, error) {
	loginURL, err := parseAbsoluteURL(flow.URL, "login URL")
	if err != nil {
		return nil, err
	}
	method, err := normalizeMethod(flow.Method, http.MethodPost)
	if err != nil {
		return nil, err
	}

	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, fmt.Errorf("create cookie jar: %w", err)
	}
	client := newClient(jar, flow.Insecure, flow.Timeout)

	var captured []*http.Cookie
	if flow.NoRedirect {
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	} else {
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if req.Response != nil {
				captured = append(captured, req.Response.Cookies()...)
			}
			if len(via) >= 10 {
				return fmt.Errorf("stopped after 10 redirects")
			}
			return nil
		}
	}

	req, err := buildRequest(ctx, method, loginURL, flow)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("login request failed: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyRead))
	if err != nil {
		return nil, fmt.Errorf("read login response: %w", err)
	}

	finalURL := loginURL.String()
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}
	if ok, why := evalPredicate(flow.SuccessStatus, flow.SuccessContains, flow.SuccessURLPrefix, resp.StatusCode, finalURL, string(body)); !ok {
		return nil, fmt.Errorf("login did not succeed: %s", why)
	}

	captured = append(captured, resp.Cookies()...)
	return &Session{
		Version:   SessionVersion,
		CreatedAt: time.Now().UTC(),
		LoginURL:  loginURL.String(),
		FinalURL:  finalURL,
		Cookies:   fromHTTPCookies(captured),
	}, nil
}

// Validate re-issues the check request with the session's cookies and reports
// whether the target still treats the caller as authenticated.
func Validate(ctx context.Context, sess *Session, check Check) (Verdict, error) {
	if sess == nil {
		return Verdict{Status: "invalid", Reason: "no session to validate"}, nil
	}
	checkURL, err := parseAbsoluteURL(check.URL, "check URL")
	if err != nil {
		return Verdict{}, err
	}
	method, err := normalizeMethod(check.Method, http.MethodGet)
	if err != nil {
		return Verdict{}, err
	}

	jar, err := cookiejar.New(nil)
	if err != nil {
		return Verdict{}, fmt.Errorf("create cookie jar: %w", err)
	}
	// Cookies are restored against the login origin so a host-only cookie keeps
	// its host-only scope.
	if base, baseErr := url.Parse(sess.LoginURL); baseErr == nil && base.Host != "" {
		jar.SetCookies(base, toHTTPCookies(sess.Cookies))
	}
	client := newClient(jar, check.Insecure, check.Timeout)

	req, err := http.NewRequestWithContext(ctx, method, checkURL.String(), http.NoBody)
	if err != nil {
		return Verdict{}, fmt.Errorf("build check request: %w", err)
	}
	req.Header.Set("User-Agent", userAgent)
	for _, h := range check.Headers {
		if strings.TrimSpace(h.Name) != "" {
			req.Header.Set(h.Name, h.Value)
		}
	}

	resp, err := client.Do(req)
	if err != nil {
		return Verdict{Status: "invalid", Reason: fmt.Sprintf("check request failed: %v", err)}, nil
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyRead))
	if err != nil {
		return Verdict{Status: "invalid", Reason: fmt.Sprintf("read check response: %v", err)}, nil
	}

	finalURL := checkURL.String()
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}
	sent := len(jar.Cookies(checkURL))

	if ok, why := evalPredicate(check.SuccessStatus, check.SuccessContains, check.SuccessURLPrefix, resp.StatusCode, finalURL, string(body)); !ok {
		return Verdict{Status: "invalid", Reason: why, StatusCode: resp.StatusCode, FinalURL: finalURL, CookiesSent: sent}, nil
	}
	return Verdict{
		OK:          true,
		Status:      "valid",
		Reason:      "the saved session authenticated the check request",
		StatusCode:  resp.StatusCode,
		FinalURL:    finalURL,
		CookiesSent: sent,
	}, nil
}

// Save writes the session to path atomically with 0600 permissions.
func Save(path string, sess *Session) error {
	if sess == nil {
		return fmt.Errorf("no session to save")
	}
	data, err := json.MarshalIndent(sess, "", "  ")
	if err != nil {
		return fmt.Errorf("encode session: %w", err)
	}
	data = append(data, '\n')
	if err := atomicfile.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("write session to %s: %w", path, err)
	}
	return nil
}

// CookieHeader renders the saved cookies as an HTTP Cookie header value
// ("name=value; name2=value2") in the session's stored order, so a tool that
// makes its own requests can attach the authenticated session. It returns ""
// for a nil or cookie-less session.
func (s *Session) CookieHeader() string {
	if s == nil || len(s.Cookies) == 0 {
		return ""
	}
	parts := make([]string, 0, len(s.Cookies))
	for _, c := range s.Cookies {
		if c.Name == "" {
			continue
		}
		parts = append(parts, c.Name+"="+c.Value)
	}
	return strings.Join(parts, "; ")
}

// Load reads a session file, refusing an unsupported schema version.
func Load(path string) (*Session, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read session file: %w", err)
	}
	var s Session
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("parse session file %s: %w", path, err)
	}
	if s.Version != SessionVersion {
		return nil, fmt.Errorf("session file %s has unsupported version %d", path, s.Version)
	}
	return &s, nil
}

// evalPredicate applies the success predicates to a response. With no predicate
// set, a 2xx/3xx status is success.
func evalPredicate(wantStatus int, contains, urlPrefix string, status int, finalURL, body string) (matched bool, reason string) {
	checks := 0
	if wantStatus != 0 {
		checks++
		if status != wantStatus {
			return false, fmt.Sprintf("expected status %d but got %d", wantStatus, status)
		}
	}
	if contains != "" {
		checks++
		if !strings.Contains(body, contains) {
			return false, fmt.Sprintf("response did not contain %q", contains)
		}
	}
	if urlPrefix != "" {
		checks++
		if !strings.HasPrefix(finalURL, urlPrefix) {
			return false, fmt.Sprintf("final URL %q does not start with %q", finalURL, urlPrefix)
		}
	}
	if checks == 0 {
		if status >= 200 && status < 400 {
			return true, ""
		}
		return false, fmt.Sprintf("no success predicate was given and the status %d is not 2xx/3xx", status)
	}
	return true, ""
}

// newClient builds the login/validation HTTP client.
func newClient(jar http.CookieJar, insecure bool, timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	transport := &http.Transport{Proxy: http.ProxyFromEnvironment}
	if insecure {
		// Explicit operator opt-in, needed for a self-signed test target.
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	// Login and validation are outbound requests like any other tool: honor the
	// process-wide egress scope guard (including its proxy-host check) when one
	// is installed.
	transport = toolguard.WrapHTTPTransportWithGlobal(transport)
	return &http.Client{Jar: jar, Timeout: timeout, Transport: transport}
}

// buildRequest composes the login request body and headers.
func buildRequest(ctx context.Context, method string, u *url.URL, flow Flow) (*http.Request, error) {
	var body io.Reader
	contentType := ""
	if method == http.MethodPost {
		if flow.JSON {
			contentType = "application/json"
			body = strings.NewReader(jsonBody(flow.Fields))
		} else {
			contentType = "application/x-www-form-urlencoded"
			body = strings.NewReader(formBody(flow.Fields))
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, fmt.Errorf("build login request: %w", err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	req.Header.Set("User-Agent", userAgent)
	for _, h := range flow.Headers {
		if strings.TrimSpace(h.Name) != "" {
			req.Header.Set(h.Name, h.Value)
		}
	}
	return req, nil
}

// formBody renders fields as an application/x-www-form-urlencoded body.
func formBody(fields []Field) string {
	values := url.Values{}
	for _, f := range fields {
		values.Add(f.Name, f.Value)
	}
	return values.Encode()
}

// jsonBody renders fields as a JSON object, preserving field order.
func jsonBody(fields []Field) string {
	var b strings.Builder
	b.WriteByte('{')
	for i, f := range fields {
		if i > 0 {
			b.WriteByte(',')
		}
		key, _ := json.Marshal(f.Name)
		value, _ := json.Marshal(f.Value)
		b.Write(key)
		b.WriteByte(':')
		b.Write(value)
	}
	b.WriteByte('}')
	return b.String()
}

// parseAbsoluteURL requires an absolute http(s) URL with a host.
func parseAbsoluteURL(raw, what string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, fmt.Errorf("%s is required", what)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%s %q is not a valid URL: %w", what, raw, err)
	}
	if u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, fmt.Errorf("%s %q must be an absolute http(s) URL", what, raw)
	}
	return u, nil
}

// normalizeMethod accepts GET/POST (case-insensitive) with a default.
func normalizeMethod(raw, def string) (string, error) {
	method := strings.ToUpper(strings.TrimSpace(raw))
	if method == "" {
		method = def
	}
	if method != http.MethodGet && method != http.MethodPost {
		return "", fmt.Errorf("method %q is not supported (GET or POST)", raw)
	}
	return method, nil
}

// fromHTTPCookies converts response cookies to saved cookies, preserving each
// cookie's scope exactly as the server set it (an empty Domain stays host-only).
// Duplicate cookies (same name/domain/path) keep the last value, and the result
// is sorted for a stable file.
func fromHTTPCookies(cookies []*http.Cookie) []SavedCookie {
	byKey := make(map[string]SavedCookie, len(cookies))
	for _, c := range cookies {
		if c == nil || c.Name == "" {
			continue
		}
		path := c.Path
		if path == "" {
			path = "/"
		}
		key := strings.ToLower(c.Domain) + "\x00" + path + "\x00" + c.Name
		byKey[key] = SavedCookie{
			Name:     c.Name,
			Value:    c.Value,
			Domain:   c.Domain,
			Path:     path,
			Expires:  c.Expires,
			Secure:   c.Secure,
			HTTPOnly: c.HttpOnly,
		}
	}
	out := make([]SavedCookie, 0, len(byKey))
	for _, c := range byKey {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Domain != out[j].Domain {
			return out[i].Domain < out[j].Domain
		}
		if out[i].Path != out[j].Path {
			return out[i].Path < out[j].Path
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// toHTTPCookies converts saved cookies back to http.Cookie values for the jar.
func toHTTPCookies(cookies []SavedCookie) []*http.Cookie {
	out := make([]*http.Cookie, 0, len(cookies))
	for _, c := range cookies {
		out = append(out, &http.Cookie{
			Name:     c.Name,
			Value:    c.Value,
			Domain:   c.Domain,
			Path:     c.Path,
			Expires:  c.Expires,
			Secure:   c.Secure,
			HttpOnly: c.HTTPOnly,
		})
	}
	return out
}
