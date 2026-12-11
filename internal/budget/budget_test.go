package budget

import (
	"errors"
	"strings"
	"testing"
)

func TestZeroPolicyIsInert(t *testing.T) {
	t.Parallel()
	var p Policy
	if p.Enabled() {
		t.Fatal("zero policy must be disabled")
	}
	g := NewGuard(p)
	if got := g.Observe(100, true); got != DecisionContinue {
		t.Fatalf("disabled guard decision = %q, want continue", got)
	}
	if g.Spent() != 100 {
		t.Fatalf("disabled guard still tracks spend: got %v", g.Spent())
	}
	var nilGuard *Guard
	if got := nilGuard.Observe(1, true); got != DecisionContinue {
		t.Fatalf("nil guard decision = %q, want continue", got)
	}
	if nilGuard.Spent() != 0 || nilGuard.Remaining() != 0 || nilGuard.Unpriced() != 0 {
		t.Fatal("nil guard must report zeroes")
	}
	if !errors.Is(nilGuard.ExceededError(), ErrExceeded) {
		t.Fatal("nil guard ExceededError must match ErrExceeded")
	}
}

func TestGuardWarnsOnceThenStops(t *testing.T) {
	t.Parallel()
	g := NewGuard(Policy{LimitUSD: 10})
	if d := g.Observe(7, true); d != DecisionContinue {
		t.Fatalf("below threshold = %q, want continue", d)
	}
	if d := g.Observe(1.5, true); d != DecisionWarn { // 8.5 >= 0.8*10
		t.Fatalf("crossing threshold = %q, want warn", d)
	}
	if d := g.Observe(0.5, true); d != DecisionContinue { // already warned once
		t.Fatalf("second crossing = %q, want continue (warn once)", d)
	}
	if d := g.Observe(1.0, true); d != DecisionStop { // 10.0 >= 10
		t.Fatalf("at ceiling = %q, want stop", d)
	}
	if !g.Policy().Enabled() {
		t.Fatal("policy must be enabled")
	}
	if err := g.ExceededError(); !errors.Is(err, ErrExceeded) {
		t.Fatalf("ExceededError = %v, want ErrExceeded", err)
	} else if !strings.Contains(err.Error(), "ceiling") {
		t.Fatalf("message should name the ceiling: %v", err)
	}
}

func TestGuardStopsImmediatelyWhenFirstTurnExceeds(t *testing.T) {
	t.Parallel()
	g := NewGuard(Policy{LimitUSD: 1})
	if d := g.Observe(5, true); d != DecisionStop {
		t.Fatalf("a single turn over the ceiling must stop: %q", d)
	}
	if g.Remaining() != 0 {
		t.Fatalf("remaining must clamp at 0, got %v", g.Remaining())
	}
}

func TestUnpricedTurnsNeverStop(t *testing.T) {
	t.Parallel()
	g := NewGuard(Policy{LimitUSD: 1})
	for i := 0; i < 5; i++ {
		if d := g.Observe(1000, false); d != DecisionContinue {
			t.Fatalf("unpriced turn decision = %q, want continue", d)
		}
	}
	if g.Unpriced() != 5 {
		t.Fatalf("unpriced count = %d, want 5", g.Unpriced())
	}
	if g.Spent() != 0 {
		t.Fatalf("unpriced turns must not add spend, got %v", g.Spent())
	}
}

func TestObserveIgnoresNegativeAndNaN(t *testing.T) {
	t.Parallel()
	g := NewGuard(Policy{LimitUSD: 10})
	g.Observe(-4, true)
	if g.Spent() != 0 {
		t.Fatalf("negative cost must not reduce spend: %v", g.Spent())
	}
	if d := g.Observe(nan(), true); d != DecisionContinue {
		t.Fatalf("NaN cost decision = %q, want continue", d)
	}
	if g.Spent() != 0 {
		t.Fatalf("NaN cost must be treated as zero, got %v", g.Spent())
	}
}

func TestWarnFractionDefaultAndClamp(t *testing.T) {
	t.Parallel()
	if got := (Policy{LimitUSD: 1}).Normalized().WarnFraction; got != DefaultWarnFraction {
		t.Fatalf("default warn fraction = %v, want %v", got, DefaultWarnFraction)
	}
	if got := (Policy{LimitUSD: 1, WarnFraction: 2}).Normalized().WarnFraction; got != DefaultWarnFraction {
		t.Fatalf("out-of-range warn fraction = %v, want default", got)
	}
	if got := (Policy{LimitUSD: 1, WarnFraction: 0.5}).Normalized().WarnFraction; got != 0.5 {
		t.Fatalf("explicit warn fraction = %v, want 0.5", got)
	}
	if (Policy{LimitUSD: -1}).Enabled() {
		t.Fatal("a negative ceiling must be disabled")
	}
}

func nan() float64 {
	var zero float64
	return zero / zero
}

// TestDelegateReserveStopsDelegatesBeforeTheRoot covers the sub-agent spend
// reserve: a delegate stops once priced spend reaches the reserve-adjusted
// ceiling, but the root agent may keep spending into the reserved share, so the
// run can still deliver a report.
func TestDelegateReserveStopsDelegatesBeforeTheRoot(t *testing.T) {
	t.Parallel()
	g := NewGuard(Policy{LimitUSD: 10, ReserveFraction: 0.2, WarnFraction: 0.5})
	if got := g.StopLimit(ClassRoot); got != 10 {
		t.Fatalf("root stop limit = %v, want 10", got)
	}
	if got := g.StopLimit(ClassDelegate); got != 8 {
		t.Fatalf("delegate stop limit = %v, want 8", got)
	}
	// A delegate spends up to 8 (the warn fires once at 5, then continues).
	if d := g.ObserveClass(5, true, ClassDelegate); d != DecisionWarn {
		t.Fatalf("delegate crossing warn line = %q, want warn", d)
	}
	if d := g.ObserveClass(2, true, ClassDelegate); d != DecisionContinue {
		t.Fatalf("delegate below its stop limit = %q, want continue", d)
	}
	if d := g.ObserveClass(1, true, ClassDelegate); d != DecisionStop {
		t.Fatalf("delegate at its stop limit = %q, want stop (spent 8)", d)
	}
	// The root may continue into the reserved share; the shared counter is 8.
	if g.Spent() != 8 {
		t.Fatalf("shared spend = %v, want 8", g.Spent())
	}
	if d := g.ObserveClass(1, true, ClassRoot); d != DecisionContinue {
		t.Fatalf("root into the reserve = %q, want continue", d)
	}
	if d := g.ObserveClass(1.5, true, ClassRoot); d != DecisionStop {
		t.Fatalf("root at the full ceiling = %q, want stop", d)
	}
	if g.RemainingFor(ClassRoot) != 0 || g.RemainingFor(ClassDelegate) != 0 {
		t.Fatalf("remaining must clamp at 0 for both classes")
	}

	// A delegate stop error names the reserve ceiling and the run ceiling.
	dg := NewGuard(Policy{LimitUSD: 10, ReserveFraction: 0.25})
	dg.ObserveClass(8, true, ClassDelegate)
	err := dg.ExceededErrorFor(ClassDelegate)
	if !errors.Is(err, ErrExceeded) {
		t.Fatalf("delegate ExceededErrorFor = %v, want ErrExceeded", err)
	}
	if !strings.Contains(err.Error(), "sub-agent reserve ceiling") || !strings.Contains(err.Error(), "run ceiling") {
		t.Fatalf("delegate stop message must name both ceilings: %v", err)
	}
}

// TestZeroReserveIsBackwardCompatible pins that an unset reserve changes nothing:
// delegates and the root share the full ceiling.
func TestZeroReserveIsBackwardCompatible(t *testing.T) {
	t.Parallel()
	g := NewGuard(Policy{LimitUSD: 10})
	if g.StopLimit(ClassDelegate) != 10 {
		t.Fatalf("with no reserve the delegate ceiling must equal the run ceiling")
	}
	if d := g.ObserveClass(10, true, ClassDelegate); d != DecisionStop {
		t.Fatalf("delegate at the full ceiling = %q, want stop", d)
	}
}

func TestReserveFractionNormalizedAndClamped(t *testing.T) {
	t.Parallel()
	if got := (Policy{LimitUSD: 1}).Normalized().ReserveFraction; got != 0 {
		t.Fatalf("default reserve = %v, want 0", got)
	}
	if got := (Policy{LimitUSD: 1, ReserveFraction: -0.5}).Normalized().ReserveFraction; got != 0 {
		t.Fatalf("negative reserve = %v, want 0", got)
	}
	// A reserve that would leave a delegate no budget is clamped below 1.
	if got := (Policy{LimitUSD: 1, ReserveFraction: 1}).Normalized().ReserveFraction; got >= 1 || got <= 0 {
		t.Fatalf("reserve >= 1 must be clamped to a sane positive share, got %v", got)
	}
	var nilGuard *Guard
	if nilGuard.StopLimit(ClassDelegate) != 0 || nilGuard.RemainingFor(ClassDelegate) != 0 {
		t.Fatal("nil guard must report zeroes for every class")
	}
	if !errors.Is(nilGuard.ExceededErrorFor(ClassDelegate), ErrExceeded) {
		t.Fatal("nil guard ExceededErrorFor must match ErrExceeded")
	}
}
