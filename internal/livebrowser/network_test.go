package livebrowser

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSession_NetworkCaptureDisabledByDefault(t *testing.T) {
	m, fake := newFakeManager(t, Options{})
	ctx := context.Background()
	s, err := m.Create(ctx, "")
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if s.NetworkEnabled() {
		t.Fatal("network capture enabled without opt-in")
	}
	// The Network domain is not enabled for a default session.
	if fake.sawCall("Network.enable") {
		t.Fatal("default session sent Network.enable")
	}
	snap := s.NetworkRequests(NetworkQuery{})
	if snap.Enabled || snap.Reason == "" || snap.Count != 0 || snap.Entries == nil || len(snap.Entries) != 0 {
		t.Fatalf("disabled snapshot = %+v", snap)
	}
}

func TestSession_NetworkCaptureRecordsBoundedMetadata(t *testing.T) {
	var mu sync.Mutex
	clock := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	now := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return clock
	}
	advance := func(d time.Duration) {
		mu.Lock()
		clock = clock.Add(d)
		mu.Unlock()
	}
	m, fake := newFakeManager(t, Options{NetworkCapture: true, Now: now})
	ctx := context.Background()
	s, err := m.Create(ctx, "")
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if !s.NetworkEnabled() {
		t.Fatal("network capture not enabled on opt-in session")
	}
	if !fake.sawCall("Network.enable") {
		t.Fatal("session never enabled the network domain")
	}

	// An XHR with a token in the query, then a successful completion. Wait for
	// each event to be read before moving the injected clock so the assertion
	// does not depend on websocket scheduling.
	fake.emit("Network.requestWillBeSent", map[string]interface{}{
		"requestId":   "r1",
		"type":        "XHR",
		"documentURL": "https://example.com/app?token=docsecret",
		"initiator":   map[string]interface{}{"type": "script", "url": "https://example.com/app.js"},
		"request":     map[string]interface{}{"url": "https://example.com/api/items?token=supersecret&page=2", "method": "GET"},
	})
	waitForNetwork(t, s, 1, func(snap NetworkSnapshot) bool { return snap.Entries[0].State == NetworkStatePending })
	advance(120 * time.Millisecond)
	fake.emit("Network.responseReceived", map[string]interface{}{
		"requestId": "r1",
		"response":  map[string]interface{}{"status": 200, "mimeType": "application/json"},
	})
	fake.emit("Network.loadingFinished", map[string]interface{}{
		"requestId": "r1", "encodedDataLength": 2048,
	})
	waitForNetwork(t, s, 1, func(snap NetworkSnapshot) bool { return snap.Entries[0].State == NetworkStateCompleted })

	// A failed fetch.
	fake.emit("Network.requestWillBeSent", map[string]interface{}{
		"requestId": "r2",
		"type":      "Fetch",
		"request":   map[string]interface{}{"url": "https://example.com/api/fail", "method": "POST"},
	})
	waitForNetwork(t, s, 2, func(snap NetworkSnapshot) bool { return snap.Entries[1].State == NetworkStatePending })
	advance(35 * time.Millisecond)
	fake.emit("Network.loadingFailed", map[string]interface{}{
		"requestId": "r2", "errorText": "net::ERR_FAILED",
	})
	waitForNetwork(t, s, 2, func(snap NetworkSnapshot) bool { return snap.Entries[1].State == NetworkStateFailed })

	// A redirect: both the redirecting request and its target are recorded.
	fake.emit("Network.requestWillBeSent", map[string]interface{}{
		"requestId": "r3",
		"type":      "Document",
		"request":   map[string]interface{}{"url": "https://example.com/old", "method": "GET"},
	})
	fake.emit("Network.requestWillBeSent", map[string]interface{}{
		"requestId": "r3",
		"type":      "Document",
		"request":   map[string]interface{}{"url": "https://example.com/new", "method": "GET"},
		"redirectResponse": map[string]interface{}{
			"url": "https://example.com/old", "status": 302, "mimeType": "text/html",
		},
	})
	fake.emit("Network.responseReceived", map[string]interface{}{
		"requestId": "r3",
		"response":  map[string]interface{}{"status": 200, "mimeType": "text/html"},
	})
	fake.emit("Network.loadingFinished", map[string]interface{}{"requestId": "r3", "encodedDataLength": 512})

	// A WebSocket handshake.
	fake.emit("Network.webSocketCreated", map[string]interface{}{
		"requestId": "ws1",
		"url":       "wss://example.com/socket",
		"initiator": map[string]interface{}{"type": "script", "url": "https://example.com/app.js"},
	})
	fake.emit("Network.webSocketHandshakeResponseReceived", map[string]interface{}{
		"requestId": "ws1",
		"response":  map[string]interface{}{"status": 101, "mimeType": ""},
	})

	snap := waitForNetwork(t, s, 5, func(snap NetworkSnapshot) bool {
		if snap.Count != 5 {
			return false
		}
		return snap.Entries[0].State == NetworkStateCompleted && snap.Entries[1].State == NetworkStateFailed &&
			snap.Entries[3].State == NetworkStateCompleted && snap.Entries[4].State == NetworkStateCompleted
	})
	if snap.Total != 5 || snap.Dropped != 0 || snap.Retained != 5 || snap.Truncated {
		t.Fatalf("snapshot counters = %+v", snap)
	}

	xhr := snap.Entries[0]
	if xhr.Method != "GET" || xhr.ResourceType != "xhr" || xhr.Status != 200 || xhr.MimeType != "application/json" ||
		xhr.State != NetworkStateCompleted || xhr.DurationMS != 120 || xhr.EncodedDataLength != 2048 {
		t.Fatalf("xhr entry = %+v", xhr)
	}
	if strings.Contains(xhr.URL, "supersecret") || !strings.Contains(xhr.URL, "token=") ||
		strings.Contains(xhr.DocumentURL, "docsecret") || xhr.Initiator != "script" ||
		!strings.Contains(xhr.InitiatorURL, "app.js") {
		t.Fatalf("xhr redaction/metadata = %+v", xhr)
	}
	if xhr.Sequence != 1 || !xhr.StartedAt.Equal(time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)) {
		t.Fatalf("xhr sequence/time = %+v", xhr)
	}

	failed := snap.Entries[1]
	if failed.ResourceType != "fetch" || failed.Method != "POST" || failed.State != NetworkStateFailed ||
		failed.ErrorText != "net::ERR_FAILED" || failed.Status != 0 || failed.DurationMS != 35 {
		t.Fatalf("failed entry = %+v", failed)
	}

	redirectOld, redirectNew := snap.Entries[2], snap.Entries[3]
	if redirectOld.URL != "https://example.com/old" || redirectOld.Status != 302 || !redirectOld.Redirected ||
		redirectOld.State != NetworkStateCompleted {
		t.Fatalf("redirect source = %+v", redirectOld)
	}
	if redirectNew.URL != "https://example.com/new" || redirectNew.Status != 200 || redirectNew.Redirected ||
		redirectNew.State != NetworkStateCompleted {
		t.Fatalf("redirect target = %+v", redirectNew)
	}

	ws := snap.Entries[4]
	if ws.ResourceType != "websocket" || ws.URL != "wss://example.com/socket" || ws.Status != 101 ||
		ws.State != NetworkStateCompleted || ws.InitiatorURL == "" {
		t.Fatalf("websocket entry = %+v", ws)
	}

	// Filters: resource type and method are case-insensitive; state and URL
	// substring select the expected rows.
	if got := s.NetworkRequests(NetworkQuery{ResourceType: "XHR"}); got.Count != 1 || got.Entries[0].URL != xhr.URL {
		t.Fatalf("resource_type filter = %+v", got)
	}
	if got := s.NetworkRequests(NetworkQuery{Method: "post"}); got.Count != 1 || got.Entries[0].Sequence != failed.Sequence {
		t.Fatalf("method filter = %+v", got)
	}
	if got := s.NetworkRequests(NetworkQuery{State: NetworkStateFailed}); got.Count != 1 || got.Entries[0].Sequence != failed.Sequence {
		t.Fatalf("state filter = %+v", got)
	}
	if got := s.NetworkRequests(NetworkQuery{URLContains: "/api/"}); got.Count != 2 {
		t.Fatalf("contains filter = %+v", got)
	}

	// Without since_sequence, limit keeps the newest rows in order.
	if got := s.NetworkRequests(NetworkQuery{Limit: 2}); got.Count != 2 || !got.Truncated ||
		got.Entries[0].Sequence != 4 || got.Entries[1].Sequence != 5 || got.NextSequence != 5 {
		t.Fatalf("newest limit = %+v", got)
	}
	// With since_sequence, limit returns the first matching rows after the
	// cursor and next_sequence advances to the last returned row so a poller
	// does not skip entries.
	if got := s.NetworkRequests(NetworkQuery{SinceSequence: 1, Limit: 2}); got.Count != 2 || !got.Truncated ||
		got.Entries[0].Sequence != 2 || got.Entries[1].Sequence != 3 || got.NextSequence != 3 {
		t.Fatalf("cursor limit = %+v", got)
	}
	if got := s.NetworkRequests(NetworkQuery{SinceSequence: 3}); got.Count != 2 || got.NextSequence != 5 {
		t.Fatalf("cursor = %+v", got)
	}
	if got := s.NetworkRequests(NetworkQuery{Limit: 9999}); got.Count != 5 || got.Truncated {
		t.Fatalf("high limit clamped query = %+v", got)
	}
}

func waitForNetwork(t *testing.T, s *Session, want int, ready func(NetworkSnapshot) bool) NetworkSnapshot {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	var snap NetworkSnapshot
	for {
		snap = s.NetworkRequests(NetworkQuery{})
		if snap.Count == want && ready(snap) {
			return snap
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %d network entries; snapshot = %+v", want, snap)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestNetworkCapture_RetentionRedactionAndTruncation(t *testing.T) {
	clock := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	now := func() time.Time { return clock }
	c := newNetworkCapture(now)
	for i := 0; i < DefaultMaxNetworkEntries+5; i++ {
		c.add("req-"+string(rune('a'+i%26))+"-"+time.Duration(i).String(), NetworkEntry{
			Method: "get", URL: "https://example.com/" + time.Duration(i).String(), ResourceType: "Script",
			StartedAt: clock,
		})
	}
	snap := c.snapshot(NetworkQuery{Limit: DefaultMaxNetworkEntries})
	if snap.Total != DefaultMaxNetworkEntries+5 || snap.Dropped != 5 ||
		snap.Retained != DefaultMaxNetworkEntries || snap.Truncated ||
		snap.Entries[0].Sequence != 6 || snap.Entries[len(snap.Entries)-1].Sequence != DefaultMaxNetworkEntries+5 {
		t.Fatalf("retention snapshot = total %d dropped %d retained %d truncated %v first %d last %d",
			snap.Total, snap.Dropped, snap.Retained, snap.Truncated, snap.Entries[0].Sequence, snap.Entries[len(snap.Entries)-1].Sequence)
	}
	if got := snap.Entries[0].ResourceType; got != "script" {
		t.Fatalf("resource type normalized to %q", got)
	}
	if got := snap.Entries[0].Method; got != "GET" {
		t.Fatalf("method normalized to %q", got)
	}
	// Updating an evicted request is a harmless no-op.
	c.updateStatus("evicted-missing", 500, "")
	c.finish("evicted-missing", 10, true, "gone")

	longURL := "https://example.com/" + strings.Repeat("a", maxNetworkURLBytes+100) + "?api_key=secret"
	c.add("long", NetworkEntry{URL: longURL, Method: "GET"})
	snap = c.snapshot(NetworkQuery{URLContains: "example.com/"})
	last := snap.Entries[len(snap.Entries)-1]
	if !last.URLTruncated || len(last.URL) > maxNetworkURLBytes || strings.Contains(last.URL, "secret") {
		t.Fatalf("long URL not bounded/redacted: len=%d truncated=%v url=%q", len(last.URL), last.URLTruncated, last.URL)
	}
}
