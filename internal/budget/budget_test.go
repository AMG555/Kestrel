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
