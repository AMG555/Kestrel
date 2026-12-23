package livebrowser

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestNavigateTimesOutWithoutHangingAndKeepsSessionUsable(t *testing.T) {
	m, fake := newFakeManager(t, Options{NavigateTimeout: 80 * time.Millisecond})
	s, err := m.Create(context.Background(), "")
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	fake.mu.Lock()
	fake.stallNavigate = true
	fake.mu.Unlock()

	start := time.Now()
	_, err = s.Navigate(context.Background(), "https://example.com/slow")
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("stalled navigation returned nil error")
	}
	if !strings.Contains(err.Error(), "did not complete within") {
		t.Fatalf("error = %q, want bounded navigation timeout explanation", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("stalled navigation took %s, want it bounded near 80ms", elapsed)
	}
	// The session exists and its evaluate path still works for a later snapshot.
	if _, err := s.Snapshot(context.Background()); err != nil {
		t.Fatalf("snapshot after navigation timeout: %v", err)
	}
}

func TestNavigateBoundsStalledReadyEvaluation(t *testing.T) {
	oldReady, oldEval, oldRefresh := readyWaitTimeout, evaluateCallTimeout, refreshCallTimeout
	readyWaitTimeout = 120 * time.Millisecond
	evaluateCallTimeout = 40 * time.Millisecond
	refreshCallTimeout = 40 * time.Millisecond
	t.Cleanup(func() {
		readyWaitTimeout, evaluateCallTimeout, refreshCallTimeout = oldReady, oldEval, oldRefresh
	})

	m, fake := newFakeManager(t, Options{NavigateTimeout: time.Second})
	s, err := m.Create(context.Background(), "")
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	fake.mu.Lock()
	fake.stallEvaluate = true
	fake.mu.Unlock()

	start := time.Now()
	_, _ = s.Navigate(context.Background(), "https://example.com/blocked-main-thread")
	elapsed := time.Since(start)
	if elapsed > time.Second {
		t.Fatalf("stalled document.readyState evaluation took %s, want it bounded by the ready wait", elapsed)
	}
}
