package livebrowser

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"kestrel/internal/authsession"
)

func validAuthSession() *authsession.Session {
	return &authsession.Session{
		Version:  authsession.SessionVersion,
		LoginURL: "https://app.example.com/login",
		Cookies: []authsession.SavedCookie{
			{Name: "sid", Value: "host-secret-value", Path: "/app", Secure: true, HTTPOnly: true},
		},
	}
}

func TestPrepareAuthCookiesScopesHostOnlyAndDomainCookies(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	future := now.Add(time.Hour)
	sess := &authsession.Session{
		Version:  authsession.SessionVersion,
		LoginURL: "https://app.example.com/login",
		Cookies: []authsession.SavedCookie{
			{Name: "sid", Value: "host-secret-value", Path: "/app", Secure: true, HTTPOnly: true},
			{Name: "pref", Value: "domain-secret-value", Domain: ".example.com", Path: "/", Expires: future},
			{Name: "old", Value: "expired-secret-value", Domain: "app.example.com", Path: "/", Expires: now.Add(-time.Minute)},
		},
	}
	host, prepared, skippedExpired, err := prepareAuthCookies(sess, now)
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}
	if host != "app.example.com" || skippedExpired != 1 || len(prepared) != 2 {
		t.Fatalf("host=%q skipped=%d prepared=%d", host, skippedExpired, len(prepared))
	}
	byName := map[string]preparedAuthCookie{}
	for _, c := range prepared {
		byName[c.summary.Name] = c
	}
	hostOnly := byName["sid"]
	if hostOnly.param["value"] != "host-secret-value" || hostOnly.param["url"] != "https://app.example.com/" ||
		hostOnly.param["path"] != "/app" || hostOnly.param["secure"] != true || hostOnly.param["httpOnly"] != true {
		t.Fatalf("host-only params = %#v", hostOnly.param)
	}
	if _, ok := hostOnly.param["domain"]; ok {
		t.Fatalf("host-only cookie sent a domain attribute: %#v", hostOnly.param)
	}
	if _, ok := hostOnly.param["expires"]; ok {
		t.Fatalf("session cookie unexpectedly sent expiry: %#v", hostOnly.param)
	}
	if !hostOnly.summary.HostOnly || hostOnly.summary.Domain != "app.example.com" {
		t.Fatalf("host-only summary = %+v", hostOnly.summary)
	}

	domainCookie := byName["pref"]
	if domainCookie.param["value"] != "domain-secret-value" || domainCookie.param["domain"] != ".example.com" {
		t.Fatalf("domain params = %#v", domainCookie.param)
	}
	if got, ok := domainCookie.param["expires"].(float64); !ok || got != float64(future.Unix()) {
		t.Fatalf("domain expires = %#v, want %d", domainCookie.param["expires"], future.Unix())
	}
	if domainCookie.summary.HostOnly || domainCookie.summary.Domain != "example.com" {
		t.Fatalf("domain summary = %+v", domainCookie.summary)
	}

	// Summaries and the prepared struct never serialize values; only the CDP
	// parameter map carries them for the browser.
	raw, err := json.Marshal(prepared)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "secret-value") {
		t.Fatalf("prepared cookies leaked values: %s", raw)
	}
}

func TestPrepareAuthCookiesAllowsHostOnlyCookieForIPLoginHost(t *testing.T) {
	now := time.Now().UTC()
	sess := &authsession.Session{
		Version:  authsession.SessionVersion,
		LoginURL: "http://127.0.0.1:8443/login",
		Cookies:  []authsession.SavedCookie{{Name: "sid", Value: "ip-secret", Path: "/"}},
	}
	host, prepared, skipped, err := prepareAuthCookies(sess, now)
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}
	if host != "127.0.0.1" || skipped != 0 || len(prepared) != 1 {
		t.Fatalf("host=%q skipped=%d prepared=%d", host, skipped, len(prepared))
	}
	if prepared[0].param["url"] != "http://127.0.0.1:8443/" || prepared[0].summary.HostOnly != true {
		t.Fatalf("ip cookie = %#v %+v", prepared[0].param, prepared[0].summary)
	}
}

func TestPrepareAuthCookiesFailsClosed(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	tooMany := make([]authsession.SavedCookie, 0, maxAuthCookies+1)
	for i := 0; i <= maxAuthCookies; i++ {
		tooMany = append(tooMany, authsession.SavedCookie{Name: "c", Value: "super-secret-value"})
	}
	cases := []struct {
		name string
		sess *authsession.Session
		want string
	}{
		{name: "nil", sess: nil, want: "no saved session"},
		{name: "wrong version", sess: &authsession.Session{Version: 99, LoginURL: "https://app.example.com/", Cookies: []authsession.SavedCookie{{Name: "sid", Value: "super-secret-value"}}}, want: "unsupported session version"},
		{name: "missing login", sess: &authsession.Session{Version: authsession.SessionVersion, Cookies: []authsession.SavedCookie{{Name: "sid", Value: "super-secret-value"}}}, want: "login URL is missing"},
		{name: "bad scheme", sess: &authsession.Session{Version: authsession.SessionVersion, LoginURL: "ftp://app.example.com/", Cookies: []authsession.SavedCookie{{Name: "sid", Value: "super-secret-value"}}}, want: "http(s) URL"},
		{name: "no cookies", sess: &authsession.Session{Version: authsession.SessionVersion, LoginURL: "https://app.example.com/"}, want: "no cookies"},
		{name: "all expired", sess: &authsession.Session{Version: authsession.SessionVersion, LoginURL: "https://app.example.com/", Cookies: []authsession.SavedCookie{{Name: "sid", Value: "super-secret-value", Expires: now.Add(-time.Second)}}}, want: "expired"},
		{name: "invalid name", sess: &authsession.Session{Version: authsession.SessionVersion, LoginURL: "https://app.example.com/", Cookies: []authsession.SavedCookie{{Name: "bad name", Value: "super-secret-value"}}}, want: "invalid name"},
		{name: "empty name", sess: &authsession.Session{Version: authsession.SessionVersion, LoginURL: "https://app.example.com/", Cookies: []authsession.SavedCookie{{Name: "", Value: "super-secret-value"}}}, want: "invalid name"},
		{name: "oversized name", sess: &authsession.Session{Version: authsession.SessionVersion, LoginURL: "https://app.example.com/", Cookies: []authsession.SavedCookie{{Name: strings.Repeat("a", maxCookieNameBytes+1), Value: "super-secret-value"}}}, want: "invalid name"},
		{name: "oversized value", sess: &authsession.Session{Version: authsession.SessionVersion, LoginURL: "https://app.example.com/", Cookies: []authsession.SavedCookie{{Name: "sid", Value: strings.Repeat("v", maxCookieValueBytes+1)}}}, want: "invalid or oversized value"},
		{name: "control value", sess: &authsession.Session{Version: authsession.SessionVersion, LoginURL: "https://app.example.com/", Cookies: []authsession.SavedCookie{{Name: "sid", Value: "super-secret\r\nvalue"}}}, want: "invalid or oversized value"},
		{name: "semicolon value", sess: &authsession.Session{Version: authsession.SessionVersion, LoginURL: "https://app.example.com/", Cookies: []authsession.SavedCookie{{Name: "sid", Value: "super-secret;value"}}}, want: "invalid or oversized value"},
		{name: "relative path", sess: &authsession.Session{Version: authsession.SessionVersion, LoginURL: "https://app.example.com/", Cookies: []authsession.SavedCookie{{Name: "sid", Value: "super-secret-value", Path: "relative"}}}, want: "invalid path"},
		{name: "unrelated domain", sess: &authsession.Session{Version: authsession.SessionVersion, LoginURL: "https://app.example.com/", Cookies: []authsession.SavedCookie{{Name: "sid", Value: "super-secret-value", Domain: "evil.com"}}}, want: "outside login host"},
		{name: "sibling domain", sess: &authsession.Session{Version: authsession.SessionVersion, LoginURL: "https://app.example.com/", Cookies: []authsession.SavedCookie{{Name: "sid", Value: "super-secret-value", Domain: "api.example.com"}}}, want: "outside login host"},
		{name: "public suffix like", sess: &authsession.Session{Version: authsession.SessionVersion, LoginURL: "https://app.example.com/", Cookies: []authsession.SavedCookie{{Name: "sid", Value: "super-secret-value", Domain: ".com"}}}, want: "not a valid scoped domain"},
		{name: "common two-label public suffix", sess: &authsession.Session{Version: authsession.SessionVersion, LoginURL: "https://app.example.co.uk/", Cookies: []authsession.SavedCookie{{Name: "sid", Value: "super-secret-value", Domain: ".co.uk"}}}, want: "not a valid scoped domain"},
		{name: "domain on IP", sess: &authsession.Session{Version: authsession.SessionVersion, LoginURL: "https://127.0.0.1/", Cookies: []authsession.SavedCookie{{Name: "sid", Value: "super-secret-value", Domain: "127.0.0.1"}}}, want: "IP login host"},
		{name: "too many cookies", sess: &authsession.Session{Version: authsession.SessionVersion, LoginURL: "https://app.example.com/", Cookies: tooMany}, want: "exceeds the limit"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, _, err := prepareAuthCookies(tc.sess, now)
			if err == nil {
				t.Fatal("expected fail-closed error")
			}
			if !errors.Is(err, ErrAuthSessionInvalid) {
				t.Fatalf("error %v does not wrap ErrAuthSessionInvalid", err)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not mention %q", err, tc.want)
			}
			if strings.Contains(err.Error(), "super-secret-value") {
				t.Fatalf("error leaked cookie value: %v", err)
			}
		})
	}
}

func TestSessionInjectAuthCookiesViaCDPWithoutValueLeak(t *testing.T) {
	m, fake := newFakeManager(t, Options{})
	ctx := context.Background()
	s, err := m.Create(ctx, "")
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	res, err := s.InjectAuthCookies(ctx, validAuthSession(), time.Now().UTC())
	if err != nil {
		t.Fatalf("inject: %v", err)
	}
	if res.SessionID != s.ID || res.LoginHost != "app.example.com" || res.Injected != 1 || res.SkippedExpired != 0 {
		t.Fatalf("injection result = %+v", res)
	}
	if len(res.Cookies) != 1 || res.Cookies[0].Name != "sid" || !res.Cookies[0].HostOnly || res.Cookies[0].Domain != "app.example.com" {
		t.Fatalf("summaries = %+v", res.Cookies)
	}
	fake.mu.Lock()
	sent := append([]map[string]interface{}(nil), fake.setCookies...)
	fake.mu.Unlock()
	if len(sent) != 1 {
		t.Fatalf("Network.setCookies payload = %#v", sent)
	}
	if sent[0]["name"] != "sid" || sent[0]["value"] != "host-secret-value" || sent[0]["path"] != "/app" {
		t.Fatalf("sent cookie = %#v", sent[0])
	}
	if _, ok := sent[0]["domain"]; ok {
		t.Fatalf("host-only cookie sent domain: %#v", sent[0])
	}
	raw, _ := json.Marshal(res)
	if strings.Contains(string(raw), "host-secret-value") {
		t.Fatalf("result leaked cookie value: %s", raw)
	}

	// A DevTools failure is reported without echoing cookie values.
	fake.mu.Lock()
	fake.failSetCookies = true
	fake.mu.Unlock()
	if _, err := s.InjectAuthCookies(ctx, validAuthSession(), time.Now().UTC()); err == nil {
		t.Fatal("CDP setCookies failure was ignored")
	} else if strings.Contains(err.Error(), "host-secret-value") {
		t.Fatalf("injection error leaked cookie value: %v", err)
	}

	// A closed session refuses injection before calling the browser.
	s.Close()
	if _, err := s.InjectAuthCookies(ctx, validAuthSession(), time.Now().UTC()); err == nil || !strings.Contains(err.Error(), "closed") {
		t.Fatalf("closed session inject err = %v", err)
	}
}

func TestSessionInjectAuthCookiesFailsBeforeCDPOnInvalidSession(t *testing.T) {
	m, fake := newFakeManager(t, Options{})
	ctx := context.Background()
	s, err := m.Create(ctx, "")
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	defer m.Close()
	bad := validAuthSession()
	bad.Cookies[0].Domain = "evil.com"
	if _, err := s.InjectAuthCookies(ctx, bad, time.Now().UTC()); !errors.Is(err, ErrAuthSessionInvalid) {
		t.Fatalf("invalid session err = %v", err)
	}
	if fake.sawCall("Network.setCookies") {
		t.Fatal("invalid session reached Network.setCookies")
	}
}

func TestCaptureAuthenticatedOneShotExportsMetadataAndClosesSession(t *testing.T) {
	m, fake := newFakeManager(t, Options{NetworkCapture: true})
	ctx := context.Background()
	fake.mu.Lock()
	fake.emitNetworkOnNavigate = true
	fake.mu.Unlock()
	store := &captureExportStore{}
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

	result, err := CaptureAuthenticated(ctx, m, AuthCaptureRequest{
		URL:            "https://example.com/app",
		ConversationID: "conv-auth",
		AuthSession:    validAuthSession(),
		Export:         true,
		Store:          store,
		Now:            now,
	})
	if err != nil {
		t.Fatalf("capture: %v", err)
	}
	if result.SessionClosed != true || result.SessionID == "" || result.Status.Closed != true {
		t.Fatalf("capture result = %+v", result)
	}
	if result.Auth == nil || result.Auth.Injected != 1 || result.Auth.LoginHost != "app.example.com" {
		t.Fatalf("auth result = %+v", result.Auth)
	}
	if result.Page.URL != "https://example.com/app" || result.Page.Text != "body text" {
		t.Fatalf("page = %+v", result.Page)
	}
	if result.Network == nil || result.Network.Count != 1 || !result.Network.Enabled {
		t.Fatalf("network snapshot = %+v", result.Network)
	}
	if result.Export == nil || result.Export.Ingested != 1 || result.Export.Source != TrafficSourceBrowser || len(store.batch) != 1 {
		t.Fatalf("export = %+v store=%d", result.Export, len(store.batch))
	}
	stored := store.batch[0]
	if stored.Method != "GET" || stored.Status != 200 || strings.Contains(stored.URL, "secret") ||
		len(stored.RequestHeaders) != 0 || len(stored.ResponseHeaders) != 0 || stored.RequestBody != "" || stored.ResponseBody != "" {
		t.Fatalf("stored exchange = %+v", stored)
	}
	if !fake.sawCall("Network.setCookies") || !fake.sawCall("Page.navigate") {
		t.Fatalf("browser calls missing: %v", fake.calls)
	}
	if sessions := m.List(); len(sessions) != 0 {
		t.Fatalf("one-shot capture left sessions open: %+v", sessions)
	}
	raw, _ := json.Marshal(result)
	if strings.Contains(string(raw), "host-secret-value") {
		t.Fatalf("capture result leaked cookie value: %s", raw)
	}
}

func TestCaptureAuthenticatedFailurePathsCloseAndValidateBeforeLaunch(t *testing.T) {
	ctx := context.Background()

	// Export requires network capture and a traffic store; neither request
	// should launch a session.
	m, fake := newFakeManager(t, Options{})
	if _, err := CaptureAuthenticated(ctx, m, AuthCaptureRequest{
		URL: "https://example.com/", AuthSession: validAuthSession(), Export: true, Store: &captureExportStore{},
	}); err == nil || !strings.Contains(err.Error(), "network capture is disabled") {
		t.Fatalf("export without network capture err = %v", err)
	}
	if fake.sawCall("Page.enable") {
		t.Fatal("export precheck launched a browser")
	}
	m2, fake2 := newFakeManager(t, Options{NetworkCapture: true})
	if _, err := CaptureAuthenticated(ctx, m2, AuthCaptureRequest{
		URL: "https://example.com/", AuthSession: validAuthSession(), Export: true,
	}); err == nil || !strings.Contains(err.Error(), "traffic store is unavailable") {
		t.Fatalf("export without store err = %v", err)
	}
	if fake2.sawCall("Page.enable") {
		t.Fatal("store precheck launched a browser")
	}

	// Refused navigation targets never reach the browser or leave a session.
	for _, target := range []string{"http://169.254.169.254/latest/meta-data/", "http://127.0.0.1:8080/", "file:///etc/passwd"} {
		m3, fake3 := newFakeManager(t, Options{})
		if _, err := CaptureAuthenticated(ctx, m3, AuthCaptureRequest{URL: target, AuthSession: validAuthSession()}); err == nil {
			t.Fatalf("target %q was accepted", target)
		}
		if fake3.sawCall("Page.navigate") || len(m3.List()) != 0 {
			t.Fatalf("refused target %q reached browser or left a session", target)
		}
	}

	// An expired or invalid session fails before launch.
	expired := validAuthSession()
	expired.Cookies[0].Expires = time.Now().Add(-time.Hour)
	m4, fake4 := newFakeManager(t, Options{})
	if _, err := CaptureAuthenticated(ctx, m4, AuthCaptureRequest{URL: "https://example.com/", AuthSession: expired}); !errors.Is(err, ErrAuthSessionInvalid) {
		t.Fatalf("expired session err = %v", err)
	}
	if fake4.sawCall("Page.enable") || len(m4.List()) != 0 {
		t.Fatal("expired session launched a browser or left a session")
	}

	// A failure after launch (cookie injection) still closes the session.
	m5, fake5 := newFakeManager(t, Options{})
	fake5.mu.Lock()
	fake5.failSetCookies = true
	fake5.mu.Unlock()
	if _, err := CaptureAuthenticated(ctx, m5, AuthCaptureRequest{URL: "https://example.com/", AuthSession: validAuthSession()}); err == nil {
		t.Fatal("cookie injection failure was ignored")
	}
	if fake5.sawCall("Page.navigate") {
		t.Fatal("navigation ran after cookie injection failed")
	}
	if sessions := m5.List(); len(sessions) != 0 {
		t.Fatalf("failed capture left session open: %+v", sessions)
	}
}
