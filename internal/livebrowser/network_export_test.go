package livebrowser

import (
	"context"
	"strings"
	"testing"
	"time"

	"kestrel/internal/traffic"
)

type captureExportStore struct {
	batch []*traffic.Exchange
	calls int
	err   error
}

func (s *captureExportStore) RecordBatch(_ context.Context, exchanges []*traffic.Exchange) error {
	s.calls++
	if s.err != nil {
		return s.err
	}
	s.batch = append(s.batch, exchanges...)
	return nil
}

func TestExportNetworkToTrafficMetadataOnlyAndBounded(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	c := newNetworkCapture(func() time.Time { return now })
	c.add("ok", NetworkEntry{
		Method: "get", URL: "https://example.com/api/items?token=supersecret&page=2",
		StartedAt: now, ResourceType: "XHR",
	})
	c.updateStatus("ok", 200, "application/json")
	now = now.Add(120 * time.Millisecond)
	c.finish("ok", 512, false, "")

	c.add("fail", NetworkEntry{
		Method: "post", URL: "https://example.com/api/fail",
		StartedAt: now,
	})
	now = now.Add(35 * time.Millisecond)
	c.finish("fail", 0, true, "net::ERR_FAILED")

	c.add("pending", NetworkEntry{
		Method: "GET", URL: "https://example.com/slow",
		StartedAt: now,
	})
	c.add("ws", NetworkEntry{
		Method: "GET", URL: "wss://example.com/socket",
		StartedAt: now, State: NetworkStateCompleted, Status: 101,
	})

	s := &Session{ID: "sess-1", network: c}
	store := &captureExportStore{}
	result, err := ExportNetworkToTraffic(context.Background(), s, NetworkQuery{}, store, now)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	if store.calls != 1 || result.Ingested != 2 || len(store.batch) != 2 {
		t.Fatalf("result=%+v batch=%d calls=%d", result, len(store.batch), store.calls)
	}
	if result.Source != TrafficSourceBrowser || result.SessionID != "sess-1" ||
		result.SkippedPending != 1 || result.SkippedScheme != 1 ||
		result.Matched != 4 || result.NextSequence != 4 || len(result.IDs) != 2 {
		t.Fatalf("counters = %+v", result)
	}
	first := store.batch[0]
	if first.Source != TrafficSourceBrowser || first.Method != "GET" || first.Status != 200 ||
		first.DurationMS != 120 || first.Host != "example.com" || first.Scheme != "https" {
		t.Fatalf("first exchange = %+v", first)
	}
	if strings.Contains(first.URL, "supersecret") || !strings.Contains(first.URL, "page=2") {
		t.Fatalf("url not redacted: %q", first.URL)
	}
	if len(first.RequestHeaders) != 0 || len(first.ResponseHeaders) != 0 ||
		first.RequestBody != "" || first.ResponseBody != "" {
		t.Fatalf("metadata-only exchange invented headers/body: %+v", first)
	}
	second := store.batch[1]
	if second.Method != "POST" || second.Error != "net::ERR_FAILED" || second.Status != 0 {
		t.Fatalf("failed exchange = %+v", second)
	}

	// Cursor export after the last sequence writes nothing.
	before := store.calls
	again, err := ExportNetworkToTraffic(context.Background(), s, NetworkQuery{SinceSequence: result.NextSequence}, store, now)
	if err != nil {
		t.Fatalf("cursor export: %v", err)
	}
	if again.Ingested != 0 || again.Matched != 0 || store.calls != before || len(store.batch) != 2 {
		t.Fatalf("cursor export = %+v calls=%d batch=%d", again, store.calls, len(store.batch))
	}

	// Filters are honored and only completed entries are exportable.
	filtered, err := ExportNetworkToTraffic(context.Background(), s, NetworkQuery{State: NetworkStateFailed, Limit: 10}, store, now)
	if err != nil || filtered.Ingested != 1 || filtered.Matched != 1 {
		t.Fatalf("filtered export = %+v err=%v", filtered, err)
	}
}

func TestExportNetworkToTrafficDisabledAndErrors(t *testing.T) {
	if _, err := ExportNetworkToTraffic(context.Background(), &Session{ID: "s"}, NetworkQuery{}, &captureExportStore{}, time.Now()); err == nil {
		t.Fatal("disabled session allowed export")
	}
	c := newNetworkCapture(time.Now)
	c.add("ok", NetworkEntry{Method: "GET", URL: "https://example.com/", StartedAt: time.Now(), State: NetworkStateCompleted, Status: 200})
	s := &Session{ID: "s", network: c}
	if _, err := ExportNetworkToTraffic(context.Background(), s, NetworkQuery{}, nil, time.Now()); err == nil {
		t.Fatal("nil store allowed export")
	}
}
