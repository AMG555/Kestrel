package traffic

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRedactHeadersAndURL(t *testing.T) {
	h := http.Header{}
	h.Set("Authorization", "Bearer super-secret")
	h.Set("Cookie", "sid=abc")
	h.Set("X-Api-Key", "k")
	h.Set("Content-Type", "application/json")

	red := RedactHeaders(h)
	if got := red.Get("Authorization"); got != Redacted {
		t.Fatalf("Authorization = %q, want %q", got, Redacted)
	}
	if got := red.Get("Cookie"); got != Redacted {
		t.Fatalf("Cookie = %q, want redacted", got)
	}
	if got := red.Get("X-Api-Key"); got != Redacted {
		t.Fatalf("X-Api-Key = %q, want redacted", got)
	}
	if got := red.Get("Content-Type"); got != "application/json" {
		t.Fatalf("Content-Type should be preserved, got %q", got)
	}
	// The original must not be mutated.
	if got := h.Get("Authorization"); got != "Bearer super-secret" {
		t.Fatalf("original header was mutated: %q", got)
	}

	url := RedactURL("https://user:pass@example.com/p?token=abc123&ok=1")
	if strings.Contains(url, "abc123") {
		t.Fatalf("query token leaked: %s", url)
	}
	if strings.Contains(url, "pass") {
		t.Fatalf("userinfo leaked: %s", url)
	}
	if !strings.Contains(url, "ok=1") {
		t.Fatalf("non-sensitive query dropped: %s", url)
	}
}

func TestRecorderCapturesResponseAndRedacts(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Test") != "yes" {
			t.Errorf("forwarded request lost X-Test header")
		}
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Set-Cookie", "sid=secret")
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, "hello")
	}))
	defer srv.Close()

	store := NewMemoryStore(0)
	rec := NewRecorder(store, Options{Source: "test"})
	if !rec.Enabled() {
		t.Fatal("recorder with a store should be enabled")
	}
	client := &http.Client{Transport: rec.Wrap(nil)}

	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL+"/x?token=abc&ok=1", nil)
	req.Header.Set("Authorization", "Bearer secret")
	req.Header.Set("X-Test", "yes")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "hello" {
		t.Fatalf("caller body = %q, want hello", body)
	}

	exchanges, err := store.List(context.Background(), Filter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(exchanges) != 1 {
		t.Fatalf("captured %d exchanges, want 1", len(exchanges))
	}
	e := exchanges[0]
	if e.Status != http.StatusCreated {
		t.Fatalf("status = %d, want 201", e.Status)
	}
	if e.Method != http.MethodGet {
		t.Fatalf("method = %q", e.Method)
	}
	if e.Source != "test" {
		t.Fatalf("source = %q", e.Source)
	}
	if e.RequestHeaders.Get("Authorization") != Redacted {
		t.Fatalf("request Authorization not redacted: %q", e.RequestHeaders.Get("Authorization"))
	}
	if e.ResponseHeaders.Get("Set-Cookie") != Redacted {
		t.Fatalf("response Set-Cookie not redacted: %q", e.ResponseHeaders.Get("Set-Cookie"))
	}
	if e.ResponseBody != "hello" || e.ResponseBodySize != 5 {
		t.Fatalf("response body = %q size=%d", e.ResponseBody, e.ResponseBodySize)
	}
	if e.ResponseBodySHA != BodySHA256("hello") {
		t.Fatalf("response body hash does not match stored bytes")
	}
	if strings.Contains(e.URL, "abc") {
		t.Fatalf("sensitive query persisted: %s", e.URL)
	}
	if recorded, _ := rec.Stats(); recorded != 1 {
		t.Fatalf("recorded stat = %d", recorded)
	}
}

func TestRecorderDisabledIsPassthrough(t *testing.T) {
	rec := NewRecorder(nil, Options{})
	if rec.Enabled() {
		t.Fatal("nil store should disable the recorder")
	}
	base := http.DefaultTransport
	if got := rec.Wrap(base); got != base {
		t.Fatal("disabled recorder should return the base transport unchanged")
	}
	var nilRec *Recorder
	if nilRec.Enabled() {
		t.Fatal("nil recorder should be disabled")
	}
}

func TestRecorderExcludesHostsAndBoundsBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "0123456789")
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	host = strings.Split(host, ":")[0]

	t.Run("excluded host", func(t *testing.T) {
		store := NewMemoryStore(0)
		rec := NewRecorder(store, Options{ExcludeHosts: []string{host}})
		client := &http.Client{Transport: rec.Wrap(nil)}
		resp, err := client.Do(newGetRequest(t, srv.URL))
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		exchanges, _ := store.List(context.Background(), Filter{})
		if len(exchanges) != 0 {
			t.Fatalf("excluded host produced %d exchanges", len(exchanges))
		}
	})

	t.Run("bounded body", func(t *testing.T) {
		store := NewMemoryStore(0)
		rec := NewRecorder(store, Options{MaxBodyBytes: 3})
		client := &http.Client{Transport: rec.Wrap(nil)}
		resp, err := client.Do(newGetRequest(t, srv.URL))
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if string(body) != "0123456789" {
			t.Fatalf("caller received a truncated body: %q", body)
		}
		exchanges, _ := store.List(context.Background(), Filter{})
		if len(exchanges) != 1 {
			t.Fatalf("captured %d exchanges", len(exchanges))
		}
		e := exchanges[0]
		if e.ResponseBody != "012" {
			t.Fatalf("captured body = %q, want 012", e.ResponseBody)
		}
		if e.ResponseBodySize != 10 {
			t.Fatalf("true size = %d, want 10", e.ResponseBodySize)
		}
	})
}

func TestMemoryStoreFiltersAndRetention(t *testing.T) {
	store := NewMemoryStore(2)
	ctx := context.Background()
	now := time.Now()
	records := []*Exchange{
		{ID: "a", CreatedAt: now.Add(-2 * time.Second), Method: "GET", Host: "a.example", Status: 200, URL: "https://a.example/1"},
		{ID: "b", CreatedAt: now.Add(-time.Second), Method: "POST", Host: "b.example", Status: 500, URL: "https://b.example/2", ResponseBody: "boom"},
		{ID: "c", CreatedAt: now, Method: "GET", Host: "a.example", Status: 200, URL: "https://a.example/3"},
	}
	for _, e := range records {
		if err := store.Record(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	if n, _ := store.Count(ctx); n != 2 {
		t.Fatalf("retention left %d exchanges, want 2", n)
	}
	// "a" is the oldest and should have been dropped.
	if _, ok, _ := store.Get(ctx, "a"); ok {
		t.Fatal("oldest exchange should have been trimmed")
	}

	all, _ := store.List(ctx, Filter{})
	if len(all) != 2 || all[0].ID != "c" {
		t.Fatalf("newest-first order broken: %+v", all)
	}

	byHost, _ := store.List(ctx, Filter{Host: "a.example"})
	if len(byHost) != 1 || byHost[0].ID != "c" {
		t.Fatalf("host filter = %+v", byHost)
	}
	byStatus, _ := store.List(ctx, Filter{Status: 500})
	if len(byStatus) != 1 || byStatus[0].ID != "b" {
		t.Fatalf("status filter = %+v", byStatus)
	}
	byBody, _ := store.List(ctx, Filter{BodyContains: "boo"})
	if len(byBody) != 1 || byBody[0].ID != "b" {
		t.Fatalf("body filter = %+v", byBody)
	}
	limited, _ := store.List(ctx, Filter{Limit: 1})
	if len(limited) != 1 {
		t.Fatalf("limit filter = %d", len(limited))
	}
}

func TestToHAR(t *testing.T) {
	now := time.Now().UTC()
	raw, err := ToHAR([]*Exchange{{
		ID: "a", CreatedAt: now, Method: "GET", URL: "https://example.com/x?q=1",
		Host: "example.com", Status: 200, DurationMS: 12,
		RequestHeaders: http.Header{"Accept": []string{"*/*"}},
	}}, "kestrel")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Log struct {
			Version string `json:"version"`
			Entries []struct {
				Request struct {
					Method string `json:"method"`
					URL    string `json:"url"`
				} `json:"request"`
				Response struct {
					Status int `json:"status"`
				} `json:"response"`
			} `json:"entries"`
		} `json:"log"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("HAR is not valid JSON: %v", err)
	}
	if doc.Log.Version != HARVersion {
		t.Fatalf("version = %q", doc.Log.Version)
	}
	if len(doc.Log.Entries) != 1 {
		t.Fatalf("entries = %d", len(doc.Log.Entries))
	}
	if doc.Log.Entries[0].Request.Method != "GET" || doc.Log.Entries[0].Response.Status != 200 {
		t.Fatalf("entry fields wrong: %+v", doc.Log.Entries[0])
	}
}

func TestReplayRecordsReplayedFrom(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "replayed")
	}))
	defer srv.Close()

	store := NewMemoryStore(0)
	original := &Exchange{
		ID:             "orig",
		Method:         http.MethodGet,
		URL:            srv.URL + "/thing",
		RequestHeaders: http.Header{"X-Keep": []string{"1"}, "Authorization": []string{Redacted}},
	}
	client := &http.Client{Transport: http.DefaultTransport}
	replayed, err := Replay(context.Background(), store, original, client, "cli")
	if err != nil {
		t.Fatal(err)
	}
	if hits != 1 {
		t.Fatalf("server hits = %d, want 1", hits)
	}
	if replayed.ReplayedFrom != "orig" {
		t.Fatalf("replayed_from = %q", replayed.ReplayedFrom)
	}
	if replayed.ResponseBody != "replayed" {
		t.Fatalf("replayed body = %q", replayed.ResponseBody)
	}
	if got := replayed.RequestHeaders.Get("X-Keep"); got != "1" {
		t.Fatalf("kept header = %q", got)
	}
	// A redacted credential must not be re-sent.
	if got := replayed.RequestHeaders.Get("Authorization"); got == Redacted {
		t.Fatal("replay recorded the redacted credential as if it were sent")
	}
	stored, _ := store.List(context.Background(), Filter{})
	if len(stored) != 1 || stored[0].ID != replayed.ID {
		t.Fatalf("replay was not persisted: %+v", stored)
	}
}

func TestHostMatching(t *testing.T) {
	cases := []struct {
		host, pattern string
		want          bool
	}{
		{"example.com", "example.com", true},
		{"api.example.com", "example.com", true},
		{"notexample.com", "example.com", false},
		{"example.com.evil", "example.com", false},
	}
	for _, c := range cases {
		if got := hostMatchesAny(c.host, []string{c.pattern}); got != c.want {
			t.Fatalf("hostMatchesAny(%q, %q) = %v, want %v", c.host, c.pattern, got, c.want)
		}
	}
}

func TestRecorderDropsInsteadOfFailing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()

	rec := NewRecorder(failingStore{}, Options{})
	client := &http.Client{Transport: rec.Wrap(nil)}
	resp, err := client.Do(newGetRequest(t, srv.URL))
	if err != nil {
		t.Fatalf("a store failure must not fail the request: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "ok" {
		t.Fatalf("body = %q", body)
	}
	recorded, dropped := rec.Stats()
	if recorded != 0 || dropped != 1 {
		t.Fatalf("stats = recorded %d dropped %d, want 0/1", recorded, dropped)
	}
}

// failingStore is a Store whose writes always fail.
type failingStore struct{}

func (failingStore) Record(context.Context, *Exchange) error {
	return errors.New("store is full")
}
func (failingStore) Get(context.Context, string) (*Exchange, bool, error) { return nil, false, nil }
func (failingStore) List(context.Context, Filter) ([]*Exchange, error)    { return nil, nil }
func (failingStore) Delete(context.Context, string) (bool, error)         { return false, nil }
func (failingStore) Clear(context.Context) (int, error)                   { return 0, nil }
func (failingStore) Count(context.Context) (int, error)                   { return 0, nil }

func TestInstallGlobalWrapsDefaultTransportOnce(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "global")
	}))
	defer srv.Close()

	original := http.DefaultTransport
	defer func() {
		http.DefaultTransport = original
		SetGlobal(nil)
	}()
	SetGlobal(nil)

	if WrapTransport(original) != original {
		t.Fatal("WrapTransport with no recorder should return the base transport unchanged")
	}
	if InstallGlobal(NewRecorder(nil, Options{})) {
		t.Fatal("a disabled recorder must not install")
	}

	store := NewMemoryStore(0)
	if !InstallGlobal(NewRecorder(store, Options{Source: "global"})) {
		t.Fatal("InstallGlobal did not install an enabled recorder")
	}
	if InstallGlobal(NewRecorder(NewMemoryStore(0), Options{})) {
		t.Fatal("a second InstallGlobal should be a no-op")
	}
	if Global() == nil || !Global().Enabled() {
		t.Fatal("Global should report the installed recorder")
	}
	if BaseTransport() == http.DefaultTransport {
		t.Fatal("BaseTransport should be the transport beneath the recorder")
	}

	// A client with no explicit transport goes through http.DefaultTransport,
	// so it must be captured now.
	resp, err := http.DefaultClient.Do(newGetRequest(t, srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	exchanges, err := store.List(context.Background(), Filter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(exchanges) != 1 || exchanges[0].Source != "global" {
		t.Fatalf("global capture = %+v", exchanges)
	}

	// A replay goes through the base transport, so it is recorded once (by the
	// replay itself), not twice by the global recorder.
	replayed, err := Replay(context.Background(), nil, exchanges[0], nil, "cli")
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if replayed.ReplayedFrom != exchanges[0].ID {
		t.Fatalf("replayed_from = %q", replayed.ReplayedFrom)
	}
	after, _ := store.List(context.Background(), Filter{})
	if len(after) != 1 {
		t.Fatalf("replay was double-recorded: %d exchanges", len(after))
	}
}

// newGetRequest builds a GET request with a context, for the test clients above.
func newGetRequest(t *testing.T, url string) *http.Request {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	return req
}
