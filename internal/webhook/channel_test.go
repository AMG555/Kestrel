package webhook

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"kestrel/internal/database"
)

func TestDispatcherSignsAndDelivers(t *testing.T) {
	var gotSig string
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSig = r.Header.Get(SignatureHeader)
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	d := NewDispatcher(Options{URL: srv.URL, Secret: "s3cret", AllowPrivate: true})
	if !d.Enabled() || !d.Signed() {
		t.Fatal("dispatcher should be enabled and signed")
	}
	evt := NewRunEvent("completed", "conv-1", "proj-1", "", 1234, time.Now())
	if err := d.Deliver(context.Background(), evt); err != nil {
		t.Fatalf("Deliver: %v", err)
	}
	if !Verify("s3cret", gotBody, gotSig) {
		t.Fatalf("receiver could not verify signature %q over %s", gotSig, gotBody)
	}
	var decoded Event
	if err := json.Unmarshal(gotBody, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Event != EventRunCompleted || decoded.Run == nil || decoded.Run.ConversationID != "conv-1" {
		t.Fatalf("payload = %+v", decoded)
	}
}

func TestDispatcherRefusesPrivateTargetWithoutOptIn(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	d := NewDispatcher(Options{URL: srv.URL}) // no AllowPrivate
	if err := d.Deliver(context.Background(), NewRunEvent("completed", "c", "", "", 0, time.Now())); err == nil {
		t.Fatal("delivery to a loopback endpoint was allowed without the opt-in")
	}
}

func TestDispatcherFiltersEvents(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	d := NewDispatcher(Options{URL: srv.URL, AllowPrivate: true, Events: map[EventType]bool{EventRunFailed: true}})
	_ = d.Deliver(context.Background(), NewRunEvent("completed", "c", "", "", 0, time.Now()))
	if hits != 0 {
		t.Fatalf("an unsubscribed event was delivered (%d hits)", hits)
	}
	_ = d.Deliver(context.Background(), NewRunEvent("failed", "c", "", "", 0, time.Now()))
	if hits != 1 {
		t.Fatalf("a subscribed event was not delivered (%d hits)", hits)
	}
}

func TestDispatcherNon2xxIsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	}))
	defer srv.Close()

	d := NewDispatcher(Options{URL: srv.URL, AllowPrivate: true})
	if err := d.Deliver(context.Background(), NewRunEvent("completed", "c", "", "", 0, time.Now())); err == nil {
		t.Fatal("a non-2xx response was treated as success")
	}
}

func TestDispatcherDoesNotFollowRedirects(t *testing.T) {
	hit := false
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit = true
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer redirector.Close()

	d := NewDispatcher(Options{URL: redirector.URL, AllowPrivate: true})
	if err := d.Deliver(context.Background(), NewRunEvent("completed", "c", "", "", 0, time.Now())); err == nil {
		t.Fatal("a redirect response was treated as success")
	}
	if hit {
		t.Fatal("the dispatcher followed a redirect")
	}
}

func TestNotifyVulnerabilityDeliversAtThreshold(t *testing.T) {
	received := make(chan Event, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var e Event
		_ = json.Unmarshal(body, &e)
		received <- e
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	d := NewDispatcher(Options{URL: srv.URL, AllowPrivate: true, MinSeverity: "high"})
	// A below-threshold finding is filtered synchronously, so it never reaches
	// the wire even though delivery is asynchronous.
	d.NotifyVulnerability(&database.Vulnerability{ID: "v1", Title: "t", Severity: "low", Type: "x", Target: "y"})
	d.NotifyVulnerability(&database.Vulnerability{ID: "v2", Title: "t2", Severity: "critical", Type: "x", Target: "y"})

	select {
	case e := <-received:
		if e.Vulnerability == nil || e.Vulnerability.ID != "v2" {
			t.Fatalf("the wrong finding was delivered: %+v", e)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the at-threshold finding was not delivered")
	}
}
