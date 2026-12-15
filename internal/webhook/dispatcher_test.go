package webhook

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"kestrel/internal/database"
)

func TestShouldAlert(t *testing.T) {
	cases := []struct {
		finding  string
		min      string
		expected bool
	}{
		{"critical", "high", true},
		{"high", "high", true},
		{"medium", "high", false},
		{"low", "medium", false},
		{"critical", "low", true},
		{"info", "info", true},
	}

	for _, tc := range cases {
		got := ShouldAlert(tc.finding, tc.min)
		if got != tc.expected {
			t.Errorf("ShouldAlert(%q, %q) = %v; want %v", tc.finding, tc.min, got, tc.expected)
		}
	}
}

func TestDispatchVulnerabilityAlert_StandardPayload(t *testing.T) {
	var receivedPayload Event
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("failed to read body: %v", err)
		}
		if err := json.Unmarshal(body, &receivedPayload); err != nil {
			t.Fatalf("failed to parse json: %v", err)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	vuln := &database.Vulnerability{
		ID:             "v-alert-1",
		Title:          "RCE via Template Injection",
		Severity:       "critical",
		Type:           "rce",
		Target:         "http://victim.corp/eval",
		Impact:         "Full system takeover",
		Recommendation: "Sanitize user input",
	}

	// The finding alert now flows through a channel: build the event and deliver
	// it. AllowPrivate admits the loopback test server.
	d := NewDispatcher(Options{URL: server.URL, MinSeverity: "high", AllowPrivate: true})
	evt, ok := d.VulnerabilityEvent(vuln)
	if !ok {
		t.Fatal("a critical finding was dropped below the minimum severity")
	}
	if err := d.Deliver(context.Background(), evt); err != nil {
		t.Fatalf("unexpected error dispatching webhook: %v", err)
	}

	if receivedPayload.Event != EventVulnerabilityDetected {
		t.Errorf("expected event 'vulnerability.detected', got %q", receivedPayload.Event)
	}
	if receivedPayload.Vulnerability == nil || receivedPayload.Vulnerability.Title != "RCE via Template Injection" {
		t.Errorf("unexpected title: %+v", receivedPayload.Vulnerability)
	}
	if receivedPayload.Vulnerability.Severity != "critical" {
		t.Errorf("expected severity 'critical', got %q", receivedPayload.Vulnerability.Severity)
	}
}

func TestDispatchVulnerabilityAlert_BelowThreshold(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	vuln := &database.Vulnerability{
		ID:       "v-alert-low",
		Title:    "Minor Header Missing",
		Severity: "low",
	}

	d := NewDispatcher(Options{URL: server.URL, MinSeverity: "high", AllowPrivate: true})
	if _, ok := d.VulnerabilityEvent(vuln); ok {
		t.Fatal("a below-threshold finding produced an alert event")
	}
	// The alert path is a no-op below threshold, so nothing reaches the wire.
	d.NotifyVulnerability(vuln)
	if calls != 0 {
		t.Errorf("expected 0 calls for below-threshold finding, got %d", calls)
	}
}
