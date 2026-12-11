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
