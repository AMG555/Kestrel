package budget

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestNormalizeModeDefaultsToStop(t *testing.T) {
	t.Parallel()
	cases := map[Mode]Mode{
		"":             ModeStop,
		"stop":         ModeStop,
		"STOP":         ModeStop,
		"pause":        ModePause,
		" Pause ":      ModePause,
		"nonsense":     ModeStop,
		Mode("Pause"):  ModePause,
		Mode("resume"): ModeStop,
	}
	for in, want := range cases {
		if got := NormalizeMode(in); got != want {
			t.Errorf("NormalizeMode(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPauseModeParksRootButNotDelegate(t *testing.T) {
	t.Parallel()
	g := NewGuard(Policy{LimitUSD: 4, WarnFraction: 0.5, Mode: ModePause, PauseSeconds: 30})

	if d := g.Observe(4, true); d != DecisionPause {
		t.Fatalf("root at the ceiling = %q, want pause", d)
	}
	if !g.Blocked() {
		t.Fatal("guard should report blocked at the ceiling")
	}
	if g.Mode() != ModePause {
		t.Fatalf("mode = %q, want pause", g.Mode())
	}

	// A delegate is never parked: the reserve exists so the root keeps budget,
	// not so a sub-agent waits.
	d := NewGuard(Policy{LimitUSD: 4, ReserveFraction: 0.5, Mode: ModePause})
	if dec := d.ObserveClass(2, true, ClassDelegate); dec != DecisionStop {
		t.Fatalf("a delegate at its reserve ceiling = %q, want stop (never pause)", dec)
	}
}

func TestRaiseLiftsCeilingAndWarnsAgain(t *testing.T) {
	t.Parallel()
	g := NewGuard(Policy{LimitUSD: 2, WarnFraction: 0.5, Mode: ModePause})
	if d := g.Observe(2, true); d != DecisionPause {
		t.Fatalf("first ceiling = %q, want pause", d)
	}
	if g.Remaining() != 0 {
		t.Fatalf("remaining at the ceiling = %v, want 0", g.Remaining())
	}

	g.Raise(6)
	if g.Blocked() {
		t.Fatal("a raise past the spend must unblock the guard")
	}
	if got := g.StopLimit(ClassRoot); got != 6 {
		t.Fatalf("stop limit after raise = %v, want 6", got)
	}
	// Spending into the new room must warn once more (the warning is re-armed).
	if d := g.Observe(1.5, true); d != DecisionWarn { // 3.5 >= 0.5*6
		t.Fatalf("crossing the new warn line = %q, want warn", d)
	}
	if d := g.Observe(2.5, true); d != DecisionPause { // 6 >= 6
		t.Fatalf("reaching the raised ceiling = %q, want pause", d)
	}
}

func TestRaiseIgnoredForInvalidLimits(t *testing.T) {
	t.Parallel()
	g := NewGuard(Policy{LimitUSD: 1, Mode: ModePause})
	g.Observe(1, true)
	g.Raise(0)
	g.Raise(-5)
	if !g.Blocked() {
		t.Fatal("a non-positive raise must not unblock the guard")
	}
	if g.StopLimit(ClassRoot) != 1 {
		t.Fatalf("limit changed by an invalid raise: %v", g.StopLimit(ClassRoot))
	}
}

func TestAwaitBudgetResumesOnRaise(t *testing.T) {
	t.Parallel()
	g := NewGuard(Policy{LimitUSD: 1, Mode: ModePause})
	g.Observe(1, true)

	done := make(chan error, 1)
	go func() { done <- g.AwaitBudget(context.Background()) }()

	// Give the waiter a moment to park, then raise the ceiling.
	select {
	case err := <-done:
		t.Fatalf("AwaitBudget returned %v before a raise", err)
	case <-time.After(20 * time.Millisecond):
	}
	g.Raise(5)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("AwaitBudget after a raise = %v, want nil", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("AwaitBudget did not wake on Raise")
	}
}

func TestAwaitBudgetHonoursContext(t *testing.T) {
	t.Parallel()
	g := NewGuard(Policy{LimitUSD: 1, Mode: ModePause})
	g.Observe(1, true)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	err := g.AwaitBudget(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("AwaitBudget with an elapsed window = %v, want DeadlineExceeded", err)
	}

	// Cancellation is reported distinctly from an elapsed window.
	cctx, ccancel := context.WithCancel(context.Background())
	ccancel()
	if err := g.AwaitBudget(cctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("AwaitBudget after cancel = %v, want Canceled", err)
	}
}

func TestAwaitBudgetReturnsImmediatelyWhenNotBlocked(t *testing.T) {
	t.Parallel()
	var nilGuard *Guard
	if err := nilGuard.AwaitBudget(context.Background()); err != nil {
		t.Fatalf("nil guard AwaitBudget = %v, want nil", err)
	}
	g := NewGuard(Policy{LimitUSD: 10, Mode: ModePause})
	if err := g.AwaitBudget(context.Background()); err != nil {
		t.Fatalf("unblocked AwaitBudget = %v, want nil", err)
	}
}

func TestPauseWindow(t *testing.T) {
	t.Parallel()
	if got, ok := (Policy{}).Normalized().PauseWindow(); !ok || got != DefaultPauseSeconds*time.Second {
		t.Fatalf("default pause window = %v ok=%v", got, ok)
	}
	if got, ok := (Policy{PauseSeconds: 12}).Normalized().PauseWindow(); !ok || got != 12*time.Second {
		t.Fatalf("configured pause window = %v ok=%v", got, ok)
	}
	if _, ok := (Policy{PauseSeconds: -1}).Normalized().PauseWindow(); ok {
		t.Fatal("a negative pause window must mean wait indefinitely")
	}
}
