package database

import (
	"context"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"kestrel/internal/traffic"

	"go.uber.org/zap"
)

func newTrafficTestDB(t *testing.T) *DB {
	t.Helper()
	db, err := NewDB(filepath.Join(t.TempDir(), "traffic.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func TestTrafficStoreRoundTrip(t *testing.T) {
	db := newTrafficTestDB(t)
	store := NewTrafficStore(db, 0)
	ctx := context.Background()

	recorded := &traffic.Exchange{
		ID:               "ex-1",
		CreatedAt:        time.Now().UTC().Truncate(time.Second),
		Method:           "POST",
		URL:              "https://api.example.test/v1/scan?page=2",
		Host:             "api.example.test",
		Scheme:           "https",
		Status:           201,
		DurationMS:       37,
		RequestHeaders:   http.Header{"Content-Type": []string{"application/json"}, "Authorization": []string{traffic.Redacted}},
		ResponseHeaders:  http.Header{"Content-Type": []string{"application/json"}},
		RequestBody:      `{"target":"app.example.test"}`,
		RequestBodySize:  27,
		ResponseBody:     `{"id":"scan-1"}`,
		ResponseBodySize: 15,
		Source:           "probe",
	}
	recorded.RequestBodySHA = traffic.BodySHA256(recorded.RequestBody)
	recorded.ResponseBodySHA = traffic.BodySHA256(recorded.ResponseBody)

	if err := store.Record(ctx, recorded); err != nil {
		t.Fatalf("Record: %v", err)
	}

	got, ok, err := store.Get(ctx, "ex-1")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if !ok {
		t.Fatal("Get did not find the recorded exchange")
	}
	if got.Method != "POST" || got.Status != 201 || got.Host != "api.example.test" {
		t.Fatalf("scalar fields wrong: %+v", got)
	}
	if got.RequestHeaders.Get("Content-Type") != "application/json" {
		t.Fatalf("request headers did not round-trip: %+v", got.RequestHeaders)
	}
	if got.RequestHeaders.Get("Authorization") != traffic.Redacted {
		t.Fatalf("redacted header did not round-trip: %+v", got.RequestHeaders)
	}
	if got.ResponseHeaders.Get("Content-Type") != "application/json" {
		t.Fatalf("response headers did not round-trip: %+v", got.ResponseHeaders)
	}
	if got.RequestBody != recorded.RequestBody || got.RequestBodySHA != recorded.RequestBodySHA || got.RequestBodySize != 27 {
		t.Fatalf("request body did not round-trip: %+v", got)
	}
	if got.ResponseBody != recorded.ResponseBody || got.ResponseBodySHA != recorded.ResponseBodySHA {
		t.Fatalf("response body did not round-trip: %+v", got)
	}
	if !got.CreatedAt.Equal(recorded.CreatedAt) {
		t.Fatalf("created_at = %v, want %v", got.CreatedAt, recorded.CreatedAt)
	}
	if got.Source != "probe" {
		t.Fatalf("source = %q", got.Source)
	}

	n, err := store.Count(ctx)
	if err != nil || n != 1 {
		t.Fatalf("Count = %d, %v", n, err)
	}
}

func TestTrafficStoreFilters(t *testing.T) {
	db := newTrafficTestDB(t)
	store := NewTrafficStore(db, 0)
	ctx := context.Background()
	base := time.Now().UTC().Truncate(time.Second)

	exchanges := []*traffic.Exchange{
		{ID: "a", CreatedAt: base.Add(-2 * time.Second), Method: "GET", Host: "a.example.test", Status: 200, URL: "https://a.example.test/one"},
		{ID: "b", CreatedAt: base.Add(-time.Second), Method: "POST", Host: "b.example.test", Status: 500, URL: "https://b.example.test/two?q=100%_done", ResponseBody: "upstream boom", Source: "webhook"},
		{ID: "c", CreatedAt: base, Method: "GET", Host: "a.example.test", Status: 200, URL: "https://a.example.test/three", RequestBody: "needle"},
	}
	for _, e := range exchanges {
		if err := store.Record(ctx, e); err != nil {
			t.Fatalf("Record(%s): %v", e.ID, err)
		}
	}

	check := func(name string, filter traffic.Filter, want ...string) {
		t.Helper()
		got, err := store.List(ctx, filter)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(got) != len(want) {
			t.Fatalf("%s: got %d results, want %d (%+v)", name, len(got), len(want), got)
		}
		for i, id := range want {
			if got[i].ID != id {
				t.Fatalf("%s: result %d = %q, want %q", name, i, got[i].ID, id)
			}
		}
	}

	check("all newest first", traffic.Filter{}, "c", "b", "a")
	check("host", traffic.Filter{Host: "a.example.test"}, "c", "a")
	check("method", traffic.Filter{Method: "post"}, "b")
	check("status", traffic.Filter{Status: 500}, "b")
	check("source", traffic.Filter{Source: "webhook"}, "b")
	check("url", traffic.Filter{URLContains: "three"}, "c")
	check("body", traffic.Filter{BodyContains: "needle"}, "c")
	check("limit", traffic.Filter{Limit: 2}, "c", "b")
	check("since", traffic.Filter{Since: base.Add(-1500 * time.Millisecond)}, "c", "b")
	// A LIKE wildcard in the filter must match literally, not as a pattern.
	check("literal percent", traffic.Filter{URLContains: "100%_done"}, "b")
	check("no percent wildcard", traffic.Filter{URLContains: "100x"})

	empty, err := store.List(ctx, traffic.Filter{BodyContains: "absent"})
	if err != nil {
		t.Fatalf("List absent: %v", err)
	}
	if len(empty) != 0 {
		t.Fatalf("absent filter matched %d", len(empty))
	}
}

func TestTrafficStoreRetentionAndDelete(t *testing.T) {
	db := newTrafficTestDB(t)
	store := NewTrafficStore(db, 2)
	ctx := context.Background()
	base := time.Now().UTC().Truncate(time.Second)

	for i, id := range []string{"old", "mid", "new"} {
		if err := store.Record(ctx, &traffic.Exchange{
			ID:        id,
			CreatedAt: base.Add(time.Duration(i) * time.Second),
			Method:    "GET",
			Host:      "example.test",
			URL:       "https://example.test/" + id,
		}); err != nil {
			t.Fatalf("Record(%s): %v", id, err)
		}
	}

	if n, _ := store.Count(ctx); n != 2 {
		t.Fatalf("retention left %d exchanges, want 2", n)
	}
	if _, ok, _ := store.Get(ctx, "old"); ok {
		t.Fatal("oldest exchange should have been trimmed")
	}
	list, err := store.List(ctx, traffic.Filter{})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(list) != 2 || list[0].ID != "new" || list[1].ID != "mid" {
		t.Fatalf("retained set = %+v", list)
	}

	deleted, err := store.Delete(ctx, "mid")
	if err != nil || !deleted {
		t.Fatalf("Delete(mid) = %v, %v", deleted, err)
	}
	deleted, err = store.Delete(ctx, "mid")
	if err != nil || deleted {
		t.Fatalf("second Delete(mid) = %v, %v", deleted, err)
	}

	cleared, err := store.Clear(ctx)
	if err != nil || cleared != 1 {
		t.Fatalf("Clear = %d, %v", cleared, err)
	}
	if n, _ := store.Count(ctx); n != 0 {
		t.Fatalf("store not empty after clear: %d", n)
	}
}

func TestTrafficStoreRequiresID(t *testing.T) {
	db := newTrafficTestDB(t)
	store := NewTrafficStore(db, 0)
	if err := store.Record(context.Background(), &traffic.Exchange{Method: "GET"}); err == nil {
		t.Fatal("Record accepted an exchange without an id")
	}
}

func TestTrafficStoreReplayLink(t *testing.T) {
	db := newTrafficTestDB(t)
	store := NewTrafficStore(db, 0)
	ctx := context.Background()

	replayed := &traffic.Exchange{
		ID:           "replay-1",
		CreatedAt:    time.Now().UTC(),
		Method:       "GET",
		Host:         "example.test",
		URL:          "https://example.test/x",
		Status:       200,
		ReplayedFrom: "original-1",
		Source:       "cli",
	}
	if err := store.Record(ctx, replayed); err != nil {
		t.Fatalf("Record: %v", err)
	}
	got, ok, err := store.Get(ctx, "replay-1")
	if err != nil || !ok {
		t.Fatalf("Get: %v, %v", ok, err)
	}
	if got.ReplayedFrom != "original-1" || got.Source != "cli" {
		t.Fatalf("replay metadata = %+v", got)
	}
}
