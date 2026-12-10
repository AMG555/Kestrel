package quiescence

import (
	"testing"
	"time"

	"kestrel/internal/runstate"
)

// testClock is a manually advanced clock.
type testClock struct {
	now time.Time
}

func newTestClock() *testClock {
	return &testClock{now: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
}

func (c *testClock) Now() time.Time          { return c.now }
func (c *testClock) Advance(d time.Duration) { c.now = c.now.Add(d) }

func TestDisabledWatcherIsNeverQuiescent(t *testing.T) {
	clock := newTestClock()
	w := New(Options{IdleWindow: 0, Clock: clock.Now})
	clock.Advance(time.Hour)
	snap := w.Snapshot()
	if snap.Enabled {
		t.Fatalf("zero window must be disabled")
	}
	if snap.Verdict != VerdictActive || snap.Quiescent() {
		t.Fatalf("disabled watcher must stay active, got %q", snap.Verdict)
	}
}

func TestQuiescentAfterIdleWindowWithNoWork(t *testing.T) {
	clock := newTestClock()
	w := New(Options{IdleWindow: 30 * time.Second, Clock: clock.Now})

	if snap := w.Snapshot(); snap.Verdict != VerdictActive {
		t.Fatalf("fresh watcher must be active, got %q", snap.Verdict)
	}

	clock.Advance(29 * time.Second)
	if snap := w.Snapshot(); snap.Quiescent() {
		t.Fatalf("must not be quiescent before the idle window elapses")
	}

	clock.Advance(1 * time.Second)
	snap := w.Snapshot()
	if !snap.Quiescent() {
		t.Fatalf("expected quiescent after idle window, got %q (idle %s)", snap.Verdict, snap.IdleFor)
	}
	if snap.IdleFor != 30*time.Second {
		t.Fatalf("idleFor = %s, want 30s", snap.IdleFor)
	}
	if snap.Progress != ProgressNone {
		t.Fatalf("no completed work must be ProgressNone, got %q", snap.Progress)
	}
	if !snap.Stalled() {
		t.Fatalf("quiescent without progress must be stalled")
	}
}

func TestActivityResetsIdleWindow(t *testing.T) {
	clock := newTestClock()
	w := New(Options{IdleWindow: 10 * time.Second, Clock: clock.Now})

	clock.Advance(9 * time.Second)
	w.Touch()
	clock.Advance(9 * time.Second)
	if snap := w.Snapshot(); snap.Quiescent() {
		t.Fatalf("touch must reset the idle window, got quiescent with idle %s", snap.IdleFor)
	}
	clock.Advance(1 * time.Second)
	if snap := w.Snapshot(); !snap.Quiescent() {
		t.Fatalf("expected quiescent one window after the last touch")
	}
}

func TestInFlightWorkPreventsQuiescence(t *testing.T) {
	clock := newTestClock()
	w := New(Options{IdleWindow: 5 * time.Second, Clock: clock.Now})

	w.Begin("mcp:exec-1")
	clock.Advance(time.Hour)
	snap := w.Snapshot()
	if snap.Quiescent() {
		t.Fatalf("work in flight must keep the run active")
	}
	if snap.InFlight != 1 {
		t.Fatalf("inFlight = %d, want 1", snap.InFlight)
	}

	w.End("mcp:exec-1")
	// End counts as activity, so the window restarts from the end.
	if snap := w.Snapshot(); snap.Quiescent() {
		t.Fatalf("window must restart from End, got quiescent")
	}
	clock.Advance(5 * time.Second)
	drained := w.Snapshot()
	if !drained.Quiescent() {
		t.Fatalf("expected quiescent once the last worker drained and the window elapsed")
	}
	if drained.InFlight != 0 {
		t.Fatalf("inFlight = %d, want 0", drained.InFlight)
	}
}

func TestBeginEndAreIdempotentAndScoped(t *testing.T) {
	clock := newTestClock()
	w := New(Options{IdleWindow: time.Second, Clock: clock.Now})

	w.Begin("a")
	w.Begin("a")
	if got := w.InFlight(); got != 1 {
		t.Fatalf("duplicate Begin must not double count, got %d", got)
	}
	w.End("unknown") // must not affect the counter
	if got := w.InFlight(); got != 1 {
		t.Fatalf("unknown End must be a no-op, got %d", got)
	}
	w.End("a")
	w.End("a")
	if got := w.InFlight(); got != 0 {
		t.Fatalf("repeated End must not underflow, got %d", got)
	}
}

func TestDoneRecordsProgress(t *testing.T) {
	clock := newTestClock()
	w := New(Options{IdleWindow: time.Second, Clock: clock.Now})

	clock.Advance(2 * time.Second)
	if snap := w.Snapshot(); snap.Progress != ProgressNone {
		t.Fatalf("no work completed yet, got %q", snap.Progress)
	}
	w.Done()
	clock.Advance(2 * time.Second)
	snap := w.Snapshot()
	if snap.Progress != ProgressMade {
		t.Fatalf("progress = %q, want made", snap.Progress)
	}
	if snap.Completed != 1 {
		t.Fatalf("completed = %d, want 1", snap.Completed)
	}
	if snap.Stalled() {
		t.Fatalf("a run that completed work is not stalled")
	}
}

func TestMinCompletedThreshold(t *testing.T) {
	clock := newTestClock()
	w := New(Options{IdleWindow: time.Second, MinCompleted: 3, Clock: clock.Now})

	w.Done()
	w.Done()
	clock.Advance(2 * time.Second)
	if snap := w.Snapshot(); snap.Progress != ProgressNone {
		t.Fatalf("below threshold must be ProgressNone, got %q", snap.Progress)
	}
	w.Done()
	if snap := w.Snapshot(); snap.Progress != ProgressMade {
		t.Fatalf("at threshold must be ProgressMade, got %q", snap.Progress)
	}
}

func TestIncompleteReasonMapping(t *testing.T) {
	clock := newTestClock()
	stalled := New(Options{IdleWindow: time.Second, Clock: clock.Now})
	clock.Advance(2 * time.Second)

	snap := stalled.Snapshot()
	code, ok := snap.IncompleteReason()
	if !ok || code != runstate.CodeRunStalled {
		t.Fatalf("stalled snapshot must map to run_stalled, got %q ok=%v", code, ok)
	}
	if !code.Hard() {
		t.Fatalf("run_stalled must be a hard reason")
	}

	progressed := New(Options{IdleWindow: time.Second, Clock: clock.Now})
	progressed.Done()
	if _, ok := progressed.Snapshot().IncompleteReason(); ok {
		t.Fatalf("a run that made progress must not map to an incompleteness code")
	}
}

func TestSnapshotAtIsDeterministic(t *testing.T) {
	base := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	w := New(Options{IdleWindow: 60 * time.Second, Clock: func() time.Time { return base }})

	snap := w.SnapshotAt(base.Add(90 * time.Second))
	if !snap.Quiescent() || snap.IdleFor != 90*time.Second {
		t.Fatalf("SnapshotAt idle = %s quiescent=%v", snap.IdleFor, snap.Quiescent())
	}
	// A clock that runs behind the activity clock must not produce negative idle.
	if back := w.SnapshotAt(base.Add(-time.Minute)); back.IdleFor != 0 {
		t.Fatalf("negative idle must clamp to 0, got %s", back.IdleFor)
	}
}

func TestNilWatcherIsSafe(t *testing.T) {
	var w *Watcher
	w.Begin("a")
	w.End("a")
	w.Touch()
	w.Done()
	if w.Enabled() || w.InFlight() != 0 {
		t.Fatalf("nil watcher must be inert")
	}
	if snap := w.Snapshot(); snap.Quiescent() {
		t.Fatalf("nil watcher must stay active")
	}
}
