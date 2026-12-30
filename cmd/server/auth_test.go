package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kestrel/internal/clierr"
)

func authTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		if r.PostFormValue("user") == "admin" && r.PostFormValue("pass") == "s3cret" {
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "tok-1", Path: "/", HttpOnly: true})
			http.Redirect(w, r, "/dashboard", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "Invalid credentials")
	})
	mux.HandleFunc("/dashboard", func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("sid"); err == nil && c.Value == "tok-1" {
			_, _ = io.WriteString(w, "Welcome, admin")
			return
		}
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestRunAuthLoginAndValidate(t *testing.T) {
	srv := authTestServer(t)
	dir := t.TempDir()
	state := filepath.Join(dir, "session.json")
	t.Setenv("KESTREL_TEST_AUTH_PASS", "s3cret")

	var out bytes.Buffer
	if err := runAuthCommand(&out, authOptions{
		Action:           "login",
		URL:              srv.URL + "/login",
		Fields:           []string{"user=admin"},
		Secrets:          []string{"pass=KESTREL_TEST_AUTH_PASS"},
		SuccessContains:  "Welcome",
		State:            state,
		SuccessURLPrefix: srv.URL + "/dashboard",
	}); err != nil {
		t.Fatalf("login: %v", err)
	}

	data, err := os.ReadFile(state)
	if err != nil {
		t.Fatalf("read session: %v", err)
	}
	if bytes.Contains(data, []byte("s3cret")) {
		t.Fatal("the password was written to the session file")
	}
	if !bytes.Contains(data, []byte("tok-1")) {
		t.Fatal("the session cookie was not saved")
	}
	info, _ := os.Stat(state)
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("session perm = %o, want 600", info.Mode().Perm())
	}
	if bytes.Contains(out.Bytes(), []byte("s3cret")) {
		t.Fatal("the password was printed to stdout")
	}

	var vout bytes.Buffer
	if err := runAuthCommand(&vout, authOptions{
		Action:          "validate",
		State:           state,
		CheckURL:        srv.URL + "/dashboard",
		SuccessContains: "Welcome",
	}); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if !strings.Contains(vout.String(), "SESSION VALID") {
		t.Fatalf("unexpected validate output: %s", vout.String())
	}
}

func TestRunAuthValidateFailsClosedOnStaleSession(t *testing.T) {
	srv := authTestServer(t)
	dir := t.TempDir()
	state := filepath.Join(dir, "stale.json")
	if err := os.WriteFile(state, []byte(`{"version":1,"login_url":"`+srv.URL+`/login","cookies":[{"name":"sid","value":"expired","path":"/"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}

	err := runAuthCommand(io.Discard, authOptions{
		Action:          "validate",
		State:           state,
		CheckURL:        srv.URL + "/dashboard",
		SuccessContains: "Welcome",
	})
	if err == nil {
		t.Fatal("a stale session must fail validation")
	}
	if clierr.CodeOf(err) != clierr.CodeAuthFailed {
		t.Fatalf("code = %s, want %s", clierr.CodeOf(err), clierr.CodeAuthFailed)
	}
}

func TestRunAuthUnknownActionAndBadArgs(t *testing.T) {
	if err := runAuthCommand(io.Discard, authOptions{Action: "rotate"}); err == nil || clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("unknown action should be a usage error, got %v", err)
	}
	if err := runAuthCommand(io.Discard, authOptions{Action: "login", URL: "http://x/login", Fields: []string{"novalue"}}); err == nil || clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("a malformed field should be a usage error, got %v", err)
	}
	if err := runAuthCommand(io.Discard, authOptions{Action: "validate", State: filepath.Join(t.TempDir(), "missing.json"), CheckURL: "http://x/y"}); err == nil {
		t.Fatal("validating a missing session must fail")
	}
}

func TestRunAuthJSONOutput(t *testing.T) {
	srv := authTestServer(t)
	dir := t.TempDir()
	state := filepath.Join(dir, "session.json")
	t.Setenv("KESTREL_TEST_AUTH_PASS", "s3cret")

	var out bytes.Buffer
	if err := runAuthCommand(&out, authOptions{
		Action:          "login",
		URL:             srv.URL + "/login",
		Fields:          []string{"user=admin", "pass=s3cret"},
		SuccessContains: "Welcome",
		State:           state,
		JSON:            true,
	}); err != nil {
		t.Fatalf("login: %v", err)
	}
	if !strings.Contains(out.String(), `"ok": true`) || !strings.Contains(out.String(), `"sid"`) {
		t.Fatalf("unexpected JSON output: %s", out.String())
	}
	if strings.Contains(out.String(), "s3cret") {
		t.Fatal("JSON output leaked the password")
	}
}

func TestRunAuthInstallsDefaultEgressGuardIncludingRedirects(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	state := filepath.Join(t.TempDir(), "session.json")
	err := runAuthCommand(io.Discard, authOptions{
		Action:  "login",
		URL:     srv.URL + "/login",
		Fields:  []string{"user=admin", "pass=secret"},
		State:   state,
		Timeout: time.Second,
	})
	if err == nil {
		t.Fatal("login redirect to a cloud metadata endpoint must be refused")
	}
	if clierr.CodeOf(err) != clierr.CodeAuthFailed {
		t.Fatalf("code = %s, want %s", clierr.CodeOf(err), clierr.CodeAuthFailed)
	}
	if !strings.Contains(err.Error(), "egress scope guard") && !strings.Contains(err.Error(), "cloud metadata") {
		t.Fatalf("error = %v, want egress guard refusal", err)
	}
	if _, statErr := os.Stat(state); !os.IsNotExist(statErr) {
		t.Fatalf("a refused login must not write %s (stat error: %v)", state, statErr)
	}
}

func TestRunAuthHonorsScopeFileForLoginAndValidate(t *testing.T) {
	dir := t.TempDir()
	scopePath := filepath.Join(dir, "scope.yaml")
	scopeYAML := `target_name: test
in_scope:
  cidrs:
    - 192.0.2.0/24
options:
  fail_closed: true
  block_cloud_metadata: true
  allow_localhost: true
`
	if err := os.WriteFile(scopePath, []byte(scopeYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	state := filepath.Join(dir, "session.json")
	err := runAuthCommand(io.Discard, authOptions{
		Action:    "login",
		URL:       "http://203.0.113.10/login",
		Fields:    []string{"user=admin", "pass=secret"},
		State:     state,
		ScopeFile: scopePath,
		Timeout:   time.Second,
	})
	if err == nil {
		t.Fatal("login outside the scope file must be refused")
	}
	if clierr.CodeOf(err) != clierr.CodeAuthFailed {
		t.Fatalf("login code = %s, want %s", clierr.CodeOf(err), clierr.CodeAuthFailed)
	}
	if !strings.Contains(err.Error(), "egress scope guard") {
		t.Fatalf("login error = %v, want egress scope guard refusal", err)
	}

	if err := os.WriteFile(state, []byte(`{"version":1,"login_url":"http://203.0.113.10/login","cookies":[{"name":"sid","value":"tok-1","path":"/"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	err = runAuthCommand(io.Discard, authOptions{
		Action:    "validate",
		State:     state,
		CheckURL:  "http://203.0.113.10/dashboard",
		ScopeFile: scopePath,
		Timeout:   time.Second,
	})
	if err == nil {
		t.Fatal("validation outside the scope file must be refused")
	}
	if clierr.CodeOf(err) != clierr.CodeAuthFailed {
		t.Fatalf("validate code = %s, want %s", clierr.CodeOf(err), clierr.CodeAuthFailed)
	}
	if !strings.Contains(err.Error(), "egress scope guard") {
		t.Fatalf("validate error = %v, want egress scope guard refusal", err)
	}
}

func TestRunAuthRejectsUnreadableScopeFile(t *testing.T) {
	err := runAuthCommand(io.Discard, authOptions{
		Action:    "login",
		URL:       "http://127.0.0.1/login",
		Fields:    []string{"user=admin"},
		State:     filepath.Join(t.TempDir(), "session.json"),
		ScopeFile: filepath.Join(t.TempDir(), "missing-scope.yaml"),
	})
	if err == nil {
		t.Fatal("an unreadable scope file must fail closed")
	}
	if clierr.CodeOf(err) != clierr.CodeConfig {
		t.Fatalf("code = %s, want %s", clierr.CodeOf(err), clierr.CodeConfig)
	}
}
