package llmrec

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDisabledRecorderIsPassthrough(t *testing.T) {
	t.Parallel()
	if FromEnv().Enabled() {
		// Guard against a polluted environment leaking into the test.
		if os.Getenv(EnvRecord) != "" || os.Getenv(EnvReplay) != "" {
			t.Skip("record/replay env is set")
		}
	}
	base := roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, errors.New("boom") })
	if got := WrapTransport(base, nil); got == nil {
		t.Fatal("WrapTransport(nil recorder) returned nil")
	}
	rec := New("", "")
	if rec.Enabled() {
		t.Fatal("empty recorder must be disabled")
	}
	if got := WrapTransport(base, rec); got != nil {
		if _, wrapped := got.(*recordingTransport); wrapped {
			t.Fatal("disabled recorder must not wrap the transport")
		}
	}
	c := &http.Client{}
	if got := WrapHTTPClient(c); got != c {
		t.Fatal("disabled recorder must return the client unchanged")
	}
	// Exported helper and nil methods must not panic.
	if EnabledFromEnv() && os.Getenv(EnvRecord) == "" && os.Getenv(EnvReplay) == "" {
		t.Fatal("EnabledFromEnv must be false with no env")
	}
	var nilRec *Recorder
	if nilRec.Enabled() || nilRec.Replaying() || nilRec.Recording() {
		t.Fatal("nil recorder must report disabled")
	}
	if r, p, m, d := nilRec.Stats(); r != 0 || p != 0 || m != 0 || d != 0 {
		t.Fatalf("nil Stats = %d,%d,%d,%d", r, p, m, d)
	}
}

func TestRecordThenReplayOffline(t *testing.T) {
	dir := t.TempDir()
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Secret", "must-not-be-stored")
		w.WriteHeader(http.StatusOK)
		quoted, _ := json.Marshal(string(body))
		_, _ = w.Write([]byte(`{"echo":` + string(quoted) + `}`))
	}))

	// Record.
	rec := New(dir, "")
	client := &http.Client{Transport: WrapTransport(srv.Client().Transport, rec)}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, srv.URL+"/v1/chat/completions", strings.NewReader(`{"stream":false}`))
	req.Header.Set("Authorization", "Bearer live-secret")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("record request: %v", err)
	}
	got, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(got) != `{"echo":"{\"stream\":false}"}` {
		t.Fatalf("recorded response body = %q", got)
	}
	if hits != 1 {
		t.Fatalf("server hits = %d, want 1", hits)
	}

	files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	if len(files) != 1 {
		t.Fatalf("cassettes written = %d, want 1", len(files))
	}
	raw, _ := os.ReadFile(files[0])
	if strings.Contains(string(raw), "live-secret") || strings.Contains(string(raw), "must-not-be-stored") {
		t.Fatalf("cassette leaked a secret: %s", raw)
	}
	if !strings.Contains(string(raw), "application/json") {
		t.Fatalf("cassette should keep content-type: %s", raw)
	}

	// Replay with the recording dir and a transport that must never be used.
	replay := New("", dir)
	dead := roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, errors.New("network used during replay") })
	client2 := &http.Client{Transport: WrapTransport(dead, replay)}
	req2, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, srv.URL+"/v1/chat/completions", strings.NewReader(`{"stream":false}`))
	req2.Header.Set("Authorization", "Bearer a-totally-different-key") // must not matter: auth is excluded from the key
	resp2, err := client2.Do(req2)
	if err != nil {
		t.Fatalf("replay request: %v", err)
	}
	got2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if string(got2) != string(got) {
		t.Fatalf("replayed body = %q, want %q", got2, got)
	}
	if resp2.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("replayed content-type = %q", resp2.Header.Get("Content-Type"))
	}
	if _, replayed, _, _ := replay.Stats(); replayed != 1 {
		t.Fatalf("replayed count = %d, want 1", replayed)
	}
	if hits != 1 {
		t.Fatalf("server hits after replay = %d, want still 1 (no network)", hits)
	}
}

func TestReplayMissFailsClosed(t *testing.T) {
	t.Parallel()
	rec := New("", t.TempDir())
	dead := roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, errors.New("network used") })
	rt := WrapTransport(dead, rec)
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://example.test/v1/chat", strings.NewReader(`{}`))
	resp, err := rt.RoundTrip(req)
	if resp != nil {
		_ = resp.Body.Close()
	}
	if err == nil {
		t.Fatal("a replay miss must be a hard error, not a live call")
	}
	if _, _, misses, _ := rec.Stats(); misses != 1 {
		t.Fatalf("misses = %d, want 1", misses)
	}
}

func TestRecordingDegradesGracefullyOnWriteFailure(t *testing.T) {
	t.Parallel()
	// Point the record dir at a path that cannot be created (a file, not a dir).
	blocker := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	rec := New(filepath.Join(blocker, "sub"), "")
	base := roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("ok"))}, nil
	})
	rt := WrapTransport(base, rec)
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://example.test/x", nil)
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("a recording write failure must not fail the request: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "ok" {
		t.Fatalf("body = %q, want ok", body)
	}
	if _, _, _, degraded := rec.Stats(); degraded != 1 {
		t.Fatalf("degraded = %d, want 1", degraded)
	}
}

func TestRequestKeyExcludesVolatileHeaders(t *testing.T) {
	t.Parallel()
	k1 := requestKey("POST", "http://x/v1", []byte(`{"a":1}`))
	k2 := requestKey("post", "http://x/v1", []byte(`{"a":1}`))
	if k1 != k2 {
		t.Fatal("method case and volatile headers must not change the key")
	}
	if k1 == requestKey("POST", "http://x/v1", []byte(`{"a":2}`)) {
		t.Fatal("different bodies must produce different keys")
	}
	if k1 == requestKey("GET", "http://x/v1", []byte(`{"a":1}`)) {
		t.Fatal("different methods must produce different keys")
	}
}

func TestWrapHTTPClientClonesAndDoesNotMutate(t *testing.T) {
	t.Setenv(EnvRecord, t.TempDir())
	t.Setenv(EnvReplay, "")
	orig := &http.Client{Transport: http.DefaultTransport}
	got := WrapHTTPClient(orig)
	if got == orig {
		t.Fatal("with recording configured, WrapHTTPClient must return a clone")
	}
	if orig.Transport != http.DefaultTransport {
		t.Fatal("the original client must not be mutated")
	}
	if _, ok := got.Transport.(*recordingTransport); !ok {
		t.Fatalf("clone transport = %T, want *recordingTransport", got.Transport)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
