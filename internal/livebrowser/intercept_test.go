package livebrowser

import (
	"context"
	"errors"
	"testing"

	"kestrel/internal/authsession"
	"kestrel/internal/toolguard"
)

func mustBrowserScope(t *testing.T, raw string) *Scope {
	t.Helper()
	scope, err := ParseScope(raw)
	if err != nil {
		t.Fatalf("ParseScope(%q): %v", raw, err)
	}
	return scope
}

func TestSession_InterceptsScopeAndUnsafeRequests(t *testing.T) {
	scope := mustBrowserScope(t, `{"targets":["192.0.2.10"],"exclude":["192.0.2.11"]}`)
	resolved := 0
	m, fake := newFakeManager(t, Options{
		ScopeResolver: func(ctx context.Context, conversationID string) (*Scope, error) {
			resolved++
			if conversationID != "conv-scoped" {
				return nil, ErrScopeUnavailable
			}
			return scope, nil
		},
	})
	ctx := context.Background()
	s, err := m.Create(ctx, "conv-scoped")
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if resolved != 1 {
		t.Fatalf("scope resolver calls = %d, want 1", resolved)
	}
	if !fake.sawCall("Fetch.enable") {
		t.Fatal("session did not enable Fetch request interception")
	}
	if fake.sawCall("Network.enable") {
		t.Fatal("session enabled Network capture while it was off")
	}
	if s.ConversationID != "conv-scoped" {
		t.Fatalf("conversation = %q", s.ConversationID)
	}

	fake.emitFetchPaused("ok-script", "http://192.0.2.10/app.js", "Script")
	if got := fake.waitFetchOutcome(t, "ok-script"); got != "continue" {
		t.Fatalf("in-scope script outcome = %q, want continue", got)
	}
	fake.emitFetchPaused("ok-ws", "ws://192.0.2.10/socket", "WebSocket")
	if got := fake.waitFetchOutcome(t, "ok-ws"); got != "continue" {
		t.Fatalf("in-scope websocket outcome = %q, want continue", got)
	}
	fake.emitFetchPaused("ok-data", "data:text/plain,ok", "Image")
	if got := fake.waitFetchOutcome(t, "ok-data"); got != "continue" {
		t.Fatalf("data URL outcome = %q, want continue", got)
	}

	blocked := []struct {
		id  string
		url string
	}{
		{"out-of-scope-subresource", "http://198.51.100.7/pixel.gif"},
		{"excluded-redirect-target", "http://192.0.2.11/next"},
		{"metadata-request", "http://169.254.169.254/latest/meta-data/"},
		{"file-request", "file:///etc/passwd"},
		{"private-request", "http://127.0.0.1:8080/admin"},
	}
	for _, tc := range blocked {
		fake.emitFetchPaused(tc.id, tc.url, "XHR")
		if got := fake.waitFetchOutcome(t, tc.id); got != "fail:BlockedByClient" {
			t.Errorf("%s (%s) outcome = %q, want fail:BlockedByClient", tc.id, tc.url, got)
		}
	}

	s.Close()
}

func TestSession_NavigateScopeAndGlobalEgressGuard(t *testing.T) {
	scope := mustBrowserScope(t, `{"targets":["192.0.2.10"]}`)
	m, fake := newFakeManager(t, Options{
		ScopeResolver: func(ctx context.Context, conversationID string) (*Scope, error) {
			return scope, nil
		},
	})
	ctx := context.Background()
	s, err := m.Create(ctx, "conv-scoped")
	if err != nil {
		t.Fatalf("create: %v", err)
	}

	pageNavigates := func() int {
		fake.mu.Lock()
		defer fake.mu.Unlock()
		n := 0
		for _, call := range fake.calls {
			if call == "Page.navigate" {
				n++
			}
		}
		return n
	}

	if _, err := s.Navigate(ctx, "http://198.51.100.7/"); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("out-of-scope navigate error = %v, want ErrOutOfScope", err)
	}
	if got := pageNavigates(); got != 0 {
		t.Fatalf("out-of-scope navigate reached Page.navigate %d times", got)
	}

	if _, err := s.Navigate(ctx, "http://192.0.2.10/"); err != nil {
		t.Fatalf("in-scope navigate: %v", err)
	}
	if got := pageNavigates(); got != 1 {
		t.Fatalf("in-scope navigate Page.navigate count = %d, want 1", got)
	}

	previous := toolguard.GetGlobalEgressGuard()
	t.Cleanup(func() { toolguard.SetGlobalEgressGuard(previous) })
	toolguard.SetGlobalEgressGuard(toolguard.NewHardenedEgressGuard(&toolguard.ScopeFilePolicy{
		TargetName:         "test-egress",
		FailClosed:         true,
		BlockCloudMetadata: true,
		InScopeDomains:     []string{"example.com"},
	}))

	if _, err := s.Navigate(ctx, "http://192.0.2.10/blocked-by-egress"); !errors.Is(err, ErrEgressBlocked) {
		t.Fatalf("egress-blocked navigate error = %v, want ErrEgressBlocked", err)
	}
	if got := pageNavigates(); got != 1 {
		t.Fatalf("egress-blocked navigate reached Page.navigate, count = %d", got)
	}

	fake.emitFetchPaused("egress-blocked-request", "http://192.0.2.10/api", "XHR")
	if got := fake.waitFetchOutcome(t, "egress-blocked-request"); got != "fail:BlockedByClient" {
		t.Fatalf("egress-blocked intercepted request outcome = %q, want fail", got)
	}

	toolguard.SetGlobalEgressGuard(nil)
	fake.emitFetchPaused("egress-cleared-request", "http://192.0.2.10/api", "XHR")
	if got := fake.waitFetchOutcome(t, "egress-cleared-request"); got != "continue" {
		t.Fatalf("intercepted request after clearing guard = %q, want continue", got)
	}
}

func TestSession_UnscopedInterceptionBlocksUnsafeTargets(t *testing.T) {
	m, fake := newFakeManager(t, Options{})
	ctx := context.Background()
	s, err := m.Create(ctx, "")
	if err != nil {
		t.Fatalf("create unbound session: %v", err)
	}
	if s.ConversationID != "" {
		t.Fatalf("unbound session conversation = %q", s.ConversationID)
	}
	fake.emitFetchPaused("unscoped-metadata", "http://169.254.169.254/latest/meta-data/", "XHR")
	if got := fake.waitFetchOutcome(t, "unscoped-metadata"); got != "fail:BlockedByClient" {
		t.Fatalf("unscoped metadata outcome = %q, want fail", got)
	}
	fake.emitFetchPaused("unscoped-private", "http://127.0.0.1:8080/", "Document")
	if got := fake.waitFetchOutcome(t, "unscoped-private"); got != "fail:BlockedByClient" {
		t.Fatalf("unscoped private outcome = %q, want fail", got)
	}
	if _, err := s.Navigate(ctx, "http://127.0.0.1:8080/"); !errors.Is(err, ErrUnsafeTarget) {
		t.Fatalf("unscoped private navigate error = %v, want ErrUnsafeTarget", err)
	}
}

func TestManager_ScopeResolverFailsClosed(t *testing.T) {
	lookupErr := errors.New("lookup failed")
	cases := []struct {
		name     string
		resolver ScopeResolver
	}{
		{name: "resolver error", resolver: func(context.Context, string) (*Scope, error) { return nil, lookupErr }},
		{name: "nil scope", resolver: func(context.Context, string) (*Scope, error) { return nil, nil }},
		{name: "scope unavailable", resolver: func(context.Context, string) (*Scope, error) { return nil, ErrScopeUnavailable }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m, fake := newFakeManager(t, Options{ScopeResolver: tc.resolver})
			if _, err := m.Create(context.Background(), "conv-1"); !errors.Is(err, ErrScopeUnavailable) {
				t.Fatalf("Create error = %v, want ErrScopeUnavailable", err)
			}
			if len(m.List()) != 0 {
				t.Fatalf("failed scope resolution left sessions: %+v", m.List())
			}
			fake.mu.Lock()
			calls := len(fake.calls)
			fake.mu.Unlock()
			if calls != 0 {
				t.Fatalf("failed scope resolution reached the browser: %v", calls)
			}
		})
	}

	called := false
	m, _ := newFakeManager(t, Options{
		ScopeResolver: func(context.Context, string) (*Scope, error) {
			called = true
			return nil, lookupErr
		},
	})
	if _, err := m.Create(context.Background(), "  "); err != nil {
		t.Fatalf("unbound session failed: %v", err)
	}
	if called {
		t.Fatal("resolver was called for an empty conversation id")
	}
}

func TestCaptureAuthenticated_ScopeBinding(t *testing.T) {
	scope := mustBrowserScope(t, `{"targets":["192.0.2.10"]}`)
	m, fake := newFakeManager(t, Options{
		ScopeResolver: func(ctx context.Context, conversationID string) (*Scope, error) {
			switch conversationID {
			case "conv-scoped":
				return scope, nil
			case "conv-missing":
				return nil, errors.Join(ErrScopeUnavailable, errors.New("conversation not found"))
			default:
				return nil, ErrScopeUnavailable
			}
		},
	})
	sess := &authsession.Session{
		Version:  authsession.SessionVersion,
		LoginURL: "https://app.example.com/login",
		Cookies: []authsession.SavedCookie{
			{Name: "sid", Value: "secret-value", Path: "/", HTTPOnly: true},
		},
	}
	ctx := context.Background()

	if _, err := CaptureAuthenticated(ctx, m, AuthCaptureRequest{
		URL:            "http://198.51.100.7/",
		ConversationID: "conv-scoped",
		AuthSession:    sess,
	}); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("out-of-scope capture error = %v, want ErrOutOfScope", err)
	}
	if fake.sawCall("Network.setCookies") || fake.sawCall("Page.navigate") {
		t.Fatal("out-of-scope capture reached the browser")
	}
	if len(m.List()) != 0 {
		t.Fatalf("out-of-scope capture left sessions: %+v", m.List())
	}

	if _, err := CaptureAuthenticated(ctx, m, AuthCaptureRequest{
		URL:            "http://192.0.2.10/app",
		ConversationID: "conv-missing",
		AuthSession:    sess,
	}); !errors.Is(err, ErrScopeUnavailable) {
		t.Fatalf("missing project capture error = %v, want ErrScopeUnavailable", err)
	}
	if len(m.List()) != 0 {
		t.Fatalf("missing project capture left sessions: %+v", m.List())
	}

	result, err := CaptureAuthenticated(ctx, m, AuthCaptureRequest{
		URL:            "http://192.0.2.10/app",
		ConversationID: "conv-scoped",
		AuthSession:    sess,
	})
	if err != nil {
		t.Fatalf("in-scope capture: %v", err)
	}
	if !result.SessionClosed || result.Auth == nil || result.Auth.Injected != 1 {
		t.Fatalf("capture result = %+v", result)
	}
	if result.Page.URL != "http://192.0.2.10/app" {
		t.Fatalf("capture page = %+v", result.Page)
	}
	if !fake.sawCall("Network.setCookies") || !fake.sawCall("Page.navigate") {
		t.Fatal("in-scope capture did not inject cookies and navigate")
	}
	if len(m.List()) != 0 {
		t.Fatalf("in-scope capture left sessions: %+v", m.List())
	}
}
