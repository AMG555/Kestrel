package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kestrel/internal/clierr"
)

// newFakeInteractsh returns a minimal Interactsh-compatible server that accepts
// registrations and reports no interactions, enough to exercise the CLI's
// register/poll/deregister plumbing without duplicating the crypto tests.
func newFakeInteractsh(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/register", "/deregister":
			w.WriteHeader(http.StatusOK)
		case "/poll":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []string{}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestRunOOBRegisterPollDeregister(t *testing.T) {
	srv := newFakeInteractsh(t)
	state := filepath.Join(t.TempDir(), "oob.json")

	var buf bytes.Buffer
	if err := runOOBCommand(&buf, oobCommandOptions{Action: "register", Server: srv.URL, State: state, JSON: true}); err != nil {
		t.Fatalf("register: %v", err)
	}
	var reg struct {
		PayloadDomain string `json:"payload_domain"`
		CorrelationID string `json:"correlation_id"`
		OOBPayload    string `json:"oob_payload"`
		OOBToken      string `json:"oob_token"`
	}
	if err := json.Unmarshal(buf.Bytes(), &reg); err != nil {
		t.Fatalf("decode register JSON: %v (%s)", err, buf.String())
	}
	if reg.PayloadDomain == "" || !strings.Contains(reg.PayloadDomain, "127.0.0.1") {
		t.Fatalf("payload domain = %q", reg.PayloadDomain)
	}
	if reg.OOBToken != reg.CorrelationID {
		t.Fatalf("oob_token = %q, want the correlation id %q", reg.OOBToken, reg.CorrelationID)
	}
	if !strings.Contains(reg.OOBPayload, reg.PayloadDomain) {
		t.Fatalf("oob_payload = %q does not embed the payload domain", reg.OOBPayload)
	}
	if _, err := os.Stat(state); err != nil {
		t.Fatalf("session file not saved: %v", err)
	}

	buf.Reset()
	if err := runOOBCommand(&buf, oobCommandOptions{Action: "poll", Server: srv.URL, State: state, JSON: true}); err != nil {
		t.Fatalf("poll: %v", err)
	}
	var poll struct {
		Count int `json:"count"`
	}
	if err := json.Unmarshal(buf.Bytes(), &poll); err != nil {
		t.Fatalf("decode poll JSON: %v (%s)", err, buf.String())
	}
	if poll.Count != 0 {
		t.Fatalf("poll count = %d, want 0", poll.Count)
	}

	if err := runOOBCommand(io.Discard, oobCommandOptions{Action: "deregister", Server: srv.URL, State: state}); err != nil {
		t.Fatalf("deregister: %v", err)
	}
	if _, err := os.Stat(state); !os.IsNotExist(err) {
		t.Fatalf("session file should be removed, stat err = %v", err)
	}
}

func TestRunOOBUnknownActionIsUsageError(t *testing.T) {
	err := runOOBCommand(io.Discard, oobCommandOptions{Action: "bogus"})
	if clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("code = %v, want usage", clierr.CodeOf(err))
	}
}

func TestRunOOBPollMissingSessionIsUsageError(t *testing.T) {
	err := runOOBCommand(io.Discard, oobCommandOptions{Action: "poll", State: filepath.Join(t.TempDir(), "absent.json")})
	if clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("code = %v, want usage", clierr.CodeOf(err))
	}
}
