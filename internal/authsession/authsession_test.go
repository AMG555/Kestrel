package authsession

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kestrel/internal/toolguard"
)

// loginServer is a tiny cookie-session app: POST /login checks credentials and
// sets a cookie, and GET /dashboard only answers with that cookie.
func loginServer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		if r.PostFormValue("user") == "admin" && r.PostFormValue("pass") == "secret" {
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "tok-123", Path: "/", HttpOnly: true})
			http.Redirect(w, r, "/dashboard", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "Invalid credentials")
	})
	mux.HandleFunc("/dashboard", func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("sid"); err == nil && c.Value == "tok-123" {
			_, _ = io.WriteString(w, "Welcome, admin")
			return
		}
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestLoginAndValidateHonorGlobalEgressGuard(t *testing.T) {
	srv := loginServer(t)

	previous := toolguard.GetGlobalEgressGuard()
	t.Cleanup(func() { toolguard.SetGlobalEgressGuard(previous) })
	toolguard.SetGlobalEgressGuard(toolguard.NewHardenedEgressGuard(&toolguard.ScopeFilePolicy{
		TargetName:         "test-scope",
		FailClosed:         true,
		BlockCloudMetadata: true,
		AllowLocalhost:     false,
		InScopeDomains:     []string{"allowed.example"},
	}))

	if _, err := Login(context.Background(), Flow{
		URL:    srv.URL + "/login",
		Fields: []Field{{"user", "admin"}, {"pass", "secret"}},
	}); err == nil || !strings.Contains(err.Error(), "egress scope guard") {
		t.Fatalf("Login error = %v, want egress guard refusal", err)
	}

	verdict, err := Validate(context.Background(), &Session{
		Version:  SessionVersion,
		LoginURL: srv.URL + "/login",
		Cookies:  []SavedCookie{{Name: "sid", Value: "tok-123", Path: "/"}},
	}, Check{
		URL:             srv.URL + "/dashboard",
		SuccessContains: "Welcome",
	})
	if err != nil {
		t.Fatalf("Validate returned transport error instead of verdict: %v", err)
	}
	if verdict.OK || !strings.Contains(verdict.Reason, "egress scope guard") {
		t.Fatalf("Validate verdict = %+v, want egress guard refusal", verdict)
	}
}

func TestAuthSessionTransportProxyCheckHonorsGlobalEgressGuard(t *testing.T) {
	previous := toolguard.GetGlobalEgressGuard()
	t.Cleanup(func() { toolguard.SetGlobalEgressGuard(previous) })
	toolguard.SetGlobalEgressGuard(toolguard.NewHardenedEgressGuard(&toolguard.ScopeFilePolicy{
		TargetName:         "test-scope",
		FailClosed:         true,
		BlockCloudMetadata: true,
		AllowLocalhost:     false,
		InScopeDomains:     []string{"allowed.example"},
	}))

	client := newClient(nil, false, time.Second)
	transport, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("client transport = %T, want *http.Transport", client.Transport)
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://203.0.113.10/login", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := transport.Proxy(req); err == nil || !strings.Contains(err.Error(), "egress scope guard") {
		t.Fatalf("proxy check error = %v, want egress guard refusal before proxy selection", err)
	}
}

func TestLoginCapturesSessionAndValidateAcceptsIt(t *testing.T) {
	t.Parallel()
	srv := loginServer(t)

	sess, err := Login(context.Background(), Flow{
		URL:             srv.URL + "/login",
		Fields:          []Field{{"user", "admin"}, {"pass", "secret"}},
		SuccessContains: "Welcome",
	})
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if len(sess.Cookies) != 1 || sess.Cookies[0].Name != "sid" || sess.Cookies[0].Value != "tok-123" {
		t.Fatalf("session cookies = %+v", sess.Cookies)
	}
	if !strings.HasSuffix(sess.FinalURL, "/dashboard") {
		t.Fatalf("final URL = %q, want the dashboard", sess.FinalURL)
	}

	verdict, err := Validate(context.Background(), sess, Check{
		URL:             srv.URL + "/dashboard",
		SuccessContains: "Welcome",
	})
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if !verdict.OK || verdict.CookiesSent != 1 {
		t.Fatalf("verdict = %+v, want valid with 1 cookie sent", verdict)
	}
}

func TestLoginRejectsBadCredentials(t *testing.T) {
	t.Parallel()
	srv := loginServer(t)

	_, err := Login(context.Background(), Flow{
		URL:             srv.URL + "/login",
		Fields:          []Field{{"user", "admin"}, {"pass", "wrong"}},
		SuccessContains: "Welcome",
	})
	if err == nil {
		t.Fatal("a failed login must return an error")
	}
	if !strings.Contains(err.Error(), "did not succeed") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestValidateRejectsStaleSession(t *testing.T) {
	t.Parallel()
	srv := loginServer(t)

	stale := &Session{
		Version:  SessionVersion,
		LoginURL: srv.URL + "/login",
		Cookies:  []SavedCookie{{Name: "sid", Value: "expired", Path: "/"}},
	}
	verdict, err := Validate(context.Background(), stale, Check{
		URL:             srv.URL + "/dashboard",
		SuccessContains: "Welcome",
	})
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if verdict.OK {
		t.Fatalf("a stale cookie must not validate: %+v", verdict)
	}
	if verdict.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", verdict.StatusCode)
	}
}

func TestLoginNoRedirectAndStatusPredicate(t *testing.T) {
	t.Parallel()
	srv := loginServer(t)

	sess, err := Login(context.Background(), Flow{
		URL:           srv.URL + "/login",
		Fields:        []Field{{"user", "admin"}, {"pass", "secret"}},
		SuccessStatus: http.StatusFound,
		NoRedirect:    true,
	})
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if len(sess.Cookies) != 1 {
		t.Fatalf("a 302 login still sets a cookie: %+v", sess.Cookies)
	}
	if !strings.HasSuffix(sess.FinalURL, "/login") {
		t.Fatalf("with NoRedirect the final URL is the login endpoint, got %q", sess.FinalURL)
	}
}

func TestLoginJSONBodyAndURLPrefix(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/login", func(w http.ResponseWriter, r *http.Request) {
		if ct := r.Header.Get("Content-Type"); ct != "application/json" {
			http.Error(w, "want json, got "+ct, http.StatusUnsupportedMediaType)
			return
		}
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		if body["token"] != "abc" {
			http.Error(w, "bad token", http.StatusUnauthorized)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "jwt", Value: "xyz", Path: "/"})
		http.Redirect(w, r, "/home", http.StatusFound)
	})
	mux.HandleFunc("/home", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "home")
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	sess, err := Login(context.Background(), Flow{
		URL:              srv.URL + "/api/login",
		JSON:             true,
		Fields:           []Field{{"token", "abc"}},
		SuccessURLPrefix: srv.URL + "/home",
	})
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if len(sess.Cookies) != 1 || sess.Cookies[0].Name != "jwt" {
		t.Fatalf("session cookies = %+v", sess.Cookies)
	}
}

func TestSaveLoadRoundTripAndPermissions(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "session.json")

	sess := &Session{
		Version:   SessionVersion,
		CreatedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		LoginURL:  "https://portal.example.test/login",
		Cookies: []SavedCookie{
			{Name: "sid", Value: "secret-token", Path: "/", HTTPOnly: true},
			{Name: "csrf", Value: "abc", Path: "/", Secure: true},
		},
	}
	if err := Save(path, sess); err != nil {
		t.Fatalf("Save: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("session file perm = %o, want 600", perm)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(loaded.Cookies) != 2 || loaded.Cookies[0].Value != "secret-token" {
		t.Fatalf("round-trip changed the session: %+v", loaded)
	}
}

func TestLoadRejectsUnsupportedVersion(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "session.json")
	if err := os.WriteFile(path, []byte(`{"version":99,"login_url":"https://x.test/login"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "unsupported version") {
		t.Fatalf("want an unsupported-version error, got %v", err)
	}
}

func TestFromHTTPCookiesDedupesAndSorts(t *testing.T) {
	t.Parallel()
	got := fromHTTPCookies([]*http.Cookie{
		{Name: "b", Value: "1", Path: "/"},
		{Name: "a", Value: "1", Path: "/"},
		{Name: "b", Value: "2", Path: "/"}, // later value wins
		{Name: "", Value: "ignored"},
		nil,
	})
	if len(got) != 2 {
		t.Fatalf("want 2 cookies, got %+v", got)
	}
	if got[0].Name != "a" || got[1].Name != "b" || got[1].Value != "2" {
		t.Fatalf("unexpected cookies: %+v", got)
	}
	if got[0].Path != "/" {
		t.Fatalf("a cookie with no path should default to '/': %+v", got[0])
	}
}

func TestArgumentValidation(t *testing.T) {
	t.Parallel()
	if _, err := parseAbsoluteURL("not-a-url", "login URL"); err == nil {
		t.Fatal("a relative URL must be rejected")
	}
	if _, err := parseAbsoluteURL("ftp://example.test/login", "login URL"); err == nil {
		t.Fatal("a non-http(s) scheme must be rejected")
	}
	if m, _ := normalizeMethod("", http.MethodPost); m != http.MethodPost {
		t.Fatalf("empty method should default to POST, got %q", m)
	}
	if _, err := normalizeMethod("DELETE", http.MethodPost); err == nil {
		t.Fatal("DELETE must be rejected")
	}
}

func TestEvalPredicateDefault(t *testing.T) {
	t.Parallel()
	if ok, _ := evalPredicate(0, "", "", 200, "https://x/", ""); !ok {
		t.Fatal("a 200 with no predicate should pass")
	}
	if ok, _ := evalPredicate(0, "", "", 500, "https://x/", ""); ok {
		t.Fatal("a 500 with no predicate should fail")
	}
	if ok, _ := evalPredicate(200, "welcome", "", 200, "https://x/", "WELCOME"); ok {
		t.Fatal("contains is case-sensitive; 'WELCOME' must not match 'welcome'")
	}
}

func TestCookieHeaderRendersSavedSession(t *testing.T) {
	t.Parallel()
	if got := (*Session)(nil).CookieHeader(); got != "" {
		t.Fatalf("nil session = %q, want empty", got)
	}
	if got := (&Session{}).CookieHeader(); got != "" {
		t.Fatalf("cookie-less session = %q, want empty", got)
	}
	sess := &Session{Cookies: []SavedCookie{
		{Name: "sid", Value: "tok-123"},
		{Name: "csrf", Value: "abc"},
	}}
	if got, want := sess.CookieHeader(), "sid=tok-123; csrf=abc"; got != want {
		t.Fatalf("CookieHeader = %q, want %q", got, want)
	}
	// A nameless cookie must be skipped rather than rendered as "=value".
	sess.Cookies = append(sess.Cookies, SavedCookie{Name: "", Value: "junk"})
	if got, want := sess.CookieHeader(), "sid=tok-123; csrf=abc"; got != want {
		t.Fatalf("CookieHeader with a nameless cookie = %q, want %q", got, want)
	}
}
