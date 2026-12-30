package livebrowser

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"kestrel/internal/authsession"
)

// ErrAuthSessionInvalid marks a saved authentication session that cannot be
// injected safely: wrong schema, bad cookie bounds, an out-of-scope domain, or
// no usable (non-expired) cookies. Errors matching it never include cookie
// values.
var ErrAuthSessionInvalid = errors.New("authentication session is invalid")

// Bounds for saved cookies injected into a live browser. A session file is
// operator-supplied, but it is still data from a login response and must not be
// able to bloat a DevTools payload or smuggle control characters into it.
const (
	maxAuthCookies      = 200
	maxCookieNameBytes  = 256
	maxCookieValueBytes = 8192
	maxCookieDomainLen  = 253
	maxCookiePathBytes  = 1024
)

// AuthCookieSummary describes a cookie injected into a browser without exposing
// its value. Names, domains, paths and flags are safe to return and audit.
type AuthCookieSummary struct {
	Name     string `json:"name"`
	Domain   string `json:"domain,omitempty"`
	Path     string `json:"path,omitempty"`
	HostOnly bool   `json:"host_only,omitempty"`
	Secure   bool   `json:"secure,omitempty"`
	HTTPOnly bool   `json:"http_only,omitempty"`
}

// AuthInjectionResult reports what was sent to the browser and what was skipped.
// Cookie values are deliberately absent.
type AuthInjectionResult struct {
	SessionID      string              `json:"session_id"`
	LoginHost      string              `json:"login_host,omitempty"`
	Injected       int                 `json:"injected"`
	SkippedExpired int                 `json:"skipped_expired"`
	Cookies        []AuthCookieSummary `json:"cookies"`
	Note           string              `json:"note,omitempty"`
}

// preparedAuthCookie is one validated cookie ready for Network.setCookies.
type preparedAuthCookie struct {
	param   map[string]interface{}
	summary AuthCookieSummary
}

// InjectAuthCookies sends the saved cookie session to the browser via the
// DevTools Network.setCookies command. Cookies are scoped relative to the
// session's saved LoginURL: host-only cookies stay host-only, an explicit
// Domain attribute is accepted only when it equals or is a parent domain of the
// login host, and an unrelated domain rejects the whole injection. Expired
// cookies are skipped and counted; if no usable cookie remains the call fails
// closed. Nothing returned or logged contains a cookie value.
func (s *Session) InjectAuthCookies(ctx context.Context, sess *authsession.Session, now time.Time) (*AuthInjectionResult, error) {
	if s == nil {
		return nil, fmt.Errorf("%w: no browser session", ErrAuthSessionInvalid)
	}
	s.mu.RLock()
	closed := s.closed
	s.mu.RUnlock()
	if closed {
		return nil, fmt.Errorf("session is closed")
	}
	if now.IsZero() {
		now = time.Now()
	}
	loginHost, prepared, skippedExpired, err := prepareAuthCookies(sess, now.UTC())
	if err != nil {
		return nil, err
	}
	if s.cdp == nil {
		return nil, fmt.Errorf("browser session has no devtools connection")
	}

	params := make([]map[string]interface{}, 0, len(prepared))
	cookies := make([]AuthCookieSummary, 0, len(prepared))
	for _, c := range prepared {
		params = append(params, c.param)
		cookies = append(cookies, c.summary)
	}
	callCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := s.cdp.Call(callCtx, "Network.setCookies", map[string]interface{}{"cookies": params}, nil); err != nil {
		return nil, fmt.Errorf("inject authentication cookies: %w", err)
	}
	s.Touch()
	return &AuthInjectionResult{
		SessionID:      s.ID,
		LoginHost:      loginHost,
		Injected:       len(prepared),
		SkippedExpired: skippedExpired,
		Cookies:        cookies,
		Note:           "Cookie values are sent to the browser over DevTools and are never returned or logged; only counts, names, domains and flags are reported.",
	}, nil
}

// prepareAuthCookies validates a saved session and turns its cookies into
// Network.setCookies parameters. It fails closed on any out-of-scope or
// malformed cookie rather than silently dropping part of the session.
func prepareAuthCookies(sess *authsession.Session, now time.Time) (loginHost string, prepared []preparedAuthCookie, skippedExpired int, err error) {
	if sess == nil {
		return "", nil, 0, fmt.Errorf("%w: no saved session", ErrAuthSessionInvalid)
	}
	if sess.Version != authsession.SessionVersion {
		return "", nil, 0, fmt.Errorf("%w: unsupported session version %d", ErrAuthSessionInvalid, sess.Version)
	}
	loginURL := strings.TrimSpace(sess.LoginURL)
	if loginURL == "" {
		return "", nil, 0, fmt.Errorf("%w: login URL is missing", ErrAuthSessionInvalid)
	}
	u, err := url.Parse(loginURL)
	if err != nil {
		return "", nil, 0, fmt.Errorf("%w: login URL is not valid", ErrAuthSessionInvalid)
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if (scheme != "http" && scheme != "https") || u.Host == "" || u.Hostname() == "" {
		return "", nil, 0, fmt.Errorf("%w: login URL must be an absolute http(s) URL", ErrAuthSessionInvalid)
	}
	loginHost = strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if loginHost == "" {
		return "", nil, 0, fmt.Errorf("%w: login URL has no host", ErrAuthSessionInvalid)
	}
	originURL := scheme + "://" + u.Host + "/"

	if len(sess.Cookies) > maxAuthCookies {
		return "", nil, 0, fmt.Errorf("%w: %d saved cookies exceeds the limit of %d", ErrAuthSessionInvalid, len(sess.Cookies), maxAuthCookies)
	}

	prepared = make([]preparedAuthCookie, 0, len(sess.Cookies))
	skippedExpired = 0
	for i, c := range sess.Cookies {
		if !validCookieName(c.Name) {
			return "", nil, 0, fmt.Errorf("%w: saved cookie %d has an invalid name", ErrAuthSessionInvalid, i+1)
		}
		if !validCookieValue(c.Value) {
			return "", nil, 0, fmt.Errorf("%w: saved cookie %q has an invalid or oversized value", ErrAuthSessionInvalid, c.Name)
		}
		if !c.Expires.IsZero() && !c.Expires.After(now) {
			skippedExpired++
			continue
		}
		path := strings.TrimSpace(c.Path)
		if path == "" {
			path = "/"
		}
		if !validCookiePath(path) {
			return "", nil, 0, fmt.Errorf("%w: saved cookie %q has an invalid path", ErrAuthSessionInvalid, c.Name)
		}
		domain := ""
		hostOnly := strings.TrimSpace(c.Domain) == ""
		if hostOnly {
			domain = loginHost
		} else {
			domain, err = normalizeCookieDomain(c.Domain, loginHost)
			if err != nil {
				return "", nil, 0, err
			}
		}
		param := map[string]interface{}{
			"name":     c.Name,
			"value":    c.Value,
			"path":     path,
			"url":      originURL,
			"secure":   c.Secure,
			"httpOnly": c.HTTPOnly,
		}
		if !hostOnly {
			// A leading dot preserves domain-cookie semantics (sent to the
			// domain and its subdomains), unlike a host-only cookie which omits
			// domain and relies on url.
			param["domain"] = "." + domain
		}
		if !c.Expires.IsZero() {
			param["expires"] = float64(c.Expires.UTC().Unix())
		}
		prepared = append(prepared, preparedAuthCookie{
			param: param,
			summary: AuthCookieSummary{
				Name:     c.Name,
				Domain:   domain,
				Path:     path,
				HostOnly: hostOnly,
				Secure:   c.Secure,
				HTTPOnly: c.HTTPOnly,
			},
		})
	}
	if len(prepared) == 0 {
		if skippedExpired > 0 {
			return "", nil, skippedExpired, fmt.Errorf("%w: no usable cookies remain (%d expired)", ErrAuthSessionInvalid, skippedExpired)
		}
		return "", nil, 0, fmt.Errorf("%w: the saved session contains no cookies", ErrAuthSessionInvalid)
	}
	return loginHost, prepared, skippedExpired, nil
}

func validCookieName(name string) bool {
	if name == "" || len(name) > maxCookieNameBytes {
		return false
	}
	for i := 0; i < len(name); i++ {
		b := name[i]
		if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') {
			continue
		}
		if !strings.ContainsRune("!#$%&'*+-.^_`|~", rune(b)) {
			return false
		}
	}
	return true
}

func validCookieValue(value string) bool {
	if len(value) > maxCookieValueBytes {
		return false
	}
	for i := 0; i < len(value); i++ {
		b := value[i]
		if b < 0x20 || b == 0x7f || b == ';' {
			return false
		}
	}
	return true
}

func validCookiePath(path string) bool {
	if len(path) > maxCookiePathBytes || !strings.HasPrefix(path, "/") {
		return false
	}
	for i := 0; i < len(path); i++ {
		b := path[i]
		if b < 0x20 || b == 0x7f || b == ';' {
			return false
		}
	}
	return true
}

func normalizeCookieDomain(raw, loginHost string) (string, error) {
	domain := strings.ToLower(strings.TrimSpace(raw))
	domain = strings.TrimPrefix(domain, ".")
	domain = strings.TrimSuffix(domain, ".")
	if domain == "" || len(domain) > maxCookieDomainLen {
		return "", fmt.Errorf("%w: saved cookie has an invalid domain", ErrAuthSessionInvalid)
	}
	if net.ParseIP(loginHost) != nil {
		return "", fmt.Errorf("%w: domain cookies are not accepted for IP login host %q", ErrAuthSessionInvalid, loginHost)
	}
	if !validCookieDomain(domain) || !strings.Contains(domain, ".") || isLikelyPublicSuffix(domain) {
		return "", fmt.Errorf("%w: saved cookie domain %q is not a valid scoped domain", ErrAuthSessionInvalid, domain)
	}
	if domain != loginHost && !strings.HasSuffix(loginHost, "."+domain) {
		return "", fmt.Errorf("%w: saved cookie domain %q is outside login host %q", ErrAuthSessionInvalid, domain, loginHost)
	}
	return domain, nil
}

// isLikelyPublicSuffix rejects bare common multi-label public suffixes without
// shipping a full public-suffix list (the browser enforces its own list too).
// A domain cookie scoped to ".co.uk" is never useful for a login host beneath
// it and is refused rather than widen the session.
func isLikelyPublicSuffix(domain string) bool {
	labels := strings.Split(domain, ".")
	if len(labels) < 2 {
		return true
	}
	if len(labels) == 2 && len(labels[1]) == 2 {
		switch labels[0] {
		case "ac", "co", "com", "edu", "go", "gov", "ne", "net", "or", "org":
			return true
		}
	}
	return false
}

func validCookieDomain(domain string) bool {
	labels := strings.Split(domain, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			b := label[i]
			if (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '-' {
				continue
			}
			return false
		}
	}
	return true
}

// AuthCaptureRequest is one turnkey authenticated browser capture. It always
// creates a throwaway session, injects the saved cookies, navigates, snapshots
// and closes the session again, whether the capture succeeds or fails.
type AuthCaptureRequest struct {
	URL            string
	ConversationID string
	AuthSession    *authsession.Session
	Export         bool
	Store          NetworkTrafficStore
	Now            time.Time
}

// AuthCaptureResult is the bounded outcome of a one-shot authenticated capture.
// The session is already closed when this is returned.
type AuthCaptureResult struct {
	SessionID     string               `json:"session_id"`
	SessionClosed bool                 `json:"session_closed"`
	Auth          *AuthInjectionResult `json:"auth"`
	Status        Status               `json:"status"`
	Page          Page                 `json:"page"`
	Network       *NetworkSnapshot     `json:"network,omitempty"`
	Export        *NetworkExportResult `json:"export,omitempty"`
}

// CaptureAuthenticated performs one bounded authenticated browser capture:
// create a session, inject the saved cookies, navigate (with the shared
// CheckNavigation guard), snapshot the page, optionally take the bounded
// network metadata snapshot and optionally export that metadata to the traffic
// log. The session is closed on every path. Exporting requires the manager's
// network capture to be enabled and a traffic store.
func CaptureAuthenticated(ctx context.Context, manager *Manager, req AuthCaptureRequest) (*AuthCaptureResult, error) {
	if manager == nil {
		return nil, ErrUnavailable
	}
	now := req.Now
	if now.IsZero() {
		now = time.Now()
	}
	now = now.UTC()

	// Validate target, project scope and saved cookies before launching a
	// browser process. The session re-checks on Navigate and on every
	// Fetch-visible page-target HTTP(S) request.
	scope, err := manager.resolveScope(ctx, req.ConversationID)
	if err != nil {
		return nil, err
	}
	if _, err := checkTargetURL(ctx, scope, manager.opts.AllowPrivate, req.URL); err != nil {
		return nil, err
	}
	if _, _, _, err := prepareAuthCookies(req.AuthSession, now); err != nil {
		return nil, err
	}
	if req.Export {
		if !manager.NetworkCaptureEnabled() {
			return nil, fmt.Errorf("browser network capture is disabled (set browser.network_capture: true)")
		}
		if req.Store == nil {
			return nil, fmt.Errorf("traffic store is unavailable")
		}
	}

	session, err := manager.Create(ctx, req.ConversationID)
	if err != nil {
		return nil, err
	}
	defer session.Close()
	defer manager.CloseSession(session.ID)

	injectCtx, cancelInject := context.WithTimeout(ctx, 10*time.Second)
	auth, err := session.InjectAuthCookies(injectCtx, req.AuthSession, now)
	cancelInject()
	if err != nil {
		return nil, err
	}

	navCtx, cancelNav := context.WithTimeout(ctx, 45*time.Second)
	_, err = session.Navigate(navCtx, req.URL)
	cancelNav()
	if err != nil {
		return nil, err
	}

	snapCtx, cancelSnap := context.WithTimeout(ctx, 20*time.Second)
	page, err := session.Snapshot(snapCtx)
	cancelSnap()
	if err != nil {
		return nil, fmt.Errorf("snapshot authenticated page: %w", err)
	}

	result := &AuthCaptureResult{
		SessionID:     session.ID,
		SessionClosed: true,
		Auth:          auth,
		Status:        session.Status(),
		Page:          page,
	}
	if session.NetworkEnabled() {
		snap := session.NetworkRequests(NetworkQuery{Limit: defaultNetworkListLimit})
		result.Network = &snap
		if req.Export {
			exportCtx, cancelExport := context.WithTimeout(ctx, 10*time.Second)
			export, err := ExportNetworkToTraffic(exportCtx, session, NetworkQuery{}, req.Store, now)
			cancelExport()
			if err != nil {
				return nil, err
			}
			result.Export = export
		}
	}
	// Close before reporting status so the returned Status accurately says the
	// throwaway session is closed. The defers remain as failure-path cleanup.
	manager.CloseSession(session.ID)
	session.Close()
	result.Status = session.Status()
	return result, nil
}

// NetworkCaptureEnabled reports whether sessions created by the manager enable
// the bounded request-metadata capture.
func (m *Manager) NetworkCaptureEnabled() bool {
	return m != nil && m.opts.NetworkCapture
}
