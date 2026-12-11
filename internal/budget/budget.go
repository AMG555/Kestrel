// Package budget enforces a per-run spend ceiling.
//
// Kestrel already records token usage per run and can price it against an
// operator-supplied rate table (internal/pricing). A cost report after the fact
// is useful, but it cannot stop the run that is burning the budget: by the time
// the operator reads it, the money is spent. This package turns the same priced
// usage into a live gate.
//
// A Guard is fed the priced cost of each model turn and returns a Decision:
// continue, warn once as the run approaches the ceiling, or stop when it is
// reached. It is deliberately small and pure — no clock, no I/O, no provider
// knowledge — so its behavior is deterministic and testable, and the caller
// owns the policy of what "stop" means for a given run.
//
// Honesty: a model with no matching rate cannot be priced, so a turn against an
// unpriced model is counted as unpriced and never stops the run. Silently
// treating an unpriced turn as free would make the ceiling a lie; the doctor
// check exists to tell the operator when a configured ceiling is unenforceable.
package budget

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"time"
)

// ErrExceeded is the sentinel returned when a run has reached its spend ceiling.
// Callers use errors.Is to recognize the stop as an intentional budget stop
// rather than a crash.
var ErrExceeded = errors.New("run spend limit exceeded")

// DefaultWarnFraction is used when a policy does not set one: warn once the run
// has spent 80% of the ceiling.
const DefaultWarnFraction = 0.8

// DefaultPauseSeconds is how long a paused run waits for a budget raise before
// it gives up and stops, when the policy does not set a window.
const DefaultPauseSeconds = 900

// Mode is the closed vocabulary of what happens when a run reaches its ceiling.
type Mode string

const (
	// ModeStop aborts the run (the default): the ceiling is final.
	ModeStop Mode = "stop"
	// ModePause parks the run at the ceiling instead of aborting it, so an
	// operator can review the spend and raise the ceiling to resume. A paused
	// run that is never resumed stops once its pause window elapses.
	ModePause Mode = "pause"
)

// NormalizeMode maps a configured value to a Mode, defaulting anything empty or
// unknown to ModeStop. Stopping is the safe default: a run must not silently
// hang on a ceiling the operator meant to be final.
func NormalizeMode(m Mode) Mode {
	if strings.EqualFold(strings.TrimSpace(string(m)), string(ModePause)) {
		return ModePause
	}
	return ModeStop
}

// Decision is the closed-vocabulary outcome of observing priced spend.
type Decision string

const (
	// DecisionContinue means the run is under the ceiling and no warning is due.
	DecisionContinue Decision = "continue"
	// DecisionWarn means the run has crossed the warning threshold. It is
	// reported once per Guard so a run cannot spam a warning every turn.
	DecisionWarn Decision = "warn"
	// DecisionStop means the ceiling has been reached and the run must stop.
	DecisionStop Decision = "stop"
	// DecisionPause means the ceiling has been reached and the policy is to
	// pause: the caller should wait (Guard.AwaitBudget) for the ceiling to be
	// raised, then continue, and stop only if the pause window elapses.
	DecisionPause Decision = "pause"
)

// DefaultReserveFraction caps an unset/out-of-range reserve: at most this share
// of the ceiling is held back from delegate spend.
const DefaultReserveFraction = 0.0

// Class distinguishes whose model turn is being priced. Root agents (the single,
// deep or supervisor orchestrator, the plan-execute planner/replanner) produce
// the final deliverable; delegates (sub-agents and the plan-execute executor)
// do the work that feeds it. A reserve lets the root keep enough budget to write
// the report even after delegates would otherwise have spent the whole ceiling.
type Class int

const (
	// ClassRoot is a root/orchestrator agent that must keep budget to deliver.
	ClassRoot Class = iota
	// ClassDelegate is a sub-agent or the plan-execute executor.
	ClassDelegate
)

// Policy is a spend ceiling. A non-positive LimitUSD means "no ceiling", so the
// zero Policy is inert.
type Policy struct {
	LimitUSD     float64
	WarnFraction float64
	// ReserveFraction is the share of LimitUSD a delegate may not spend: a
	// delegate stops once priced spend reaches LimitUSD*(1-ReserveFraction), so
	// the root agent always has the reserved portion left to write the
	// deliverable. 0 (the default) disables the reserve, so delegates and the
	// root share the full ceiling. Values >= 1 are clamped so a delegate is
	// never left with a zero budget purely by misconfiguration.
	ReserveFraction float64
	Currency        string
	// Mode selects what happens when the ceiling is reached: ModeStop (default)
	// aborts the run, ModePause parks it until AwaitBudget sees the ceiling
	// raised (or the caller's context ends).
	Mode Mode
	// PauseSeconds is the pause window: how long a paused run waits for a raise
	// before it gives up, in seconds. 0 (unset) means DefaultPauseSeconds; a
	// negative value means wait until the caller's context ends (no window).
	PauseSeconds int
}

// Normalized clamps the warning and reserve fractions to sane ranges and fills
// defaults, so callers that display the policy (e.g. the doctor check) show the
// values that will actually be applied.
func (p Policy) Normalized() Policy {
	f := p.WarnFraction
	if math.IsNaN(f) || f <= 0 || f > 1 {
		f = DefaultWarnFraction
	}
	p.WarnFraction = f
	r := p.ReserveFraction
	if math.IsNaN(r) || r < 0 {
		r = DefaultReserveFraction
	}
	if r >= 1 {
		r = 0.99
	}
	p.ReserveFraction = r
	p.Mode = NormalizeMode(p.Mode)
	if p.PauseSeconds == 0 {
		p.PauseSeconds = DefaultPauseSeconds
	}
	return p
}

// PauseWindow returns how long a paused run waits for a raise before it stops.
// ok is false when the policy waits indefinitely (until the caller's context
// ends), i.e. PauseSeconds < 0.
func (p Policy) PauseWindow() (d time.Duration, ok bool) {
	if p.PauseSeconds < 0 {
		return 0, false
	}
	return time.Duration(p.PauseSeconds) * time.Second, true
}

// Enabled reports whether the policy imposes a ceiling.
func (p Policy) Enabled() bool {
	return !math.IsNaN(p.LimitUSD) && p.LimitUSD > 0
}

// Guard accumulates priced spend against a Policy. It is safe for concurrent use
// because model turns of one run can complete on different goroutines.
type Guard struct {
	mu       sync.Mutex
	policy   Policy
	spent    float64
	warned   bool
	unpriced int
	// raised is closed and replaced by Raise to wake every AwaitBudget waiter.
	// It is created with the guard so a waiter always has a channel to select on.
	raised chan struct{}
}

// NewGuard builds a Guard for a policy, normalizing the warning fraction.
func NewGuard(p Policy) *Guard {
	return &Guard{policy: p.Normalized(), raised: make(chan struct{})}
}

// Policy returns the normalized policy in force.
func (g *Guard) Policy() Policy {
	if g == nil {
		return Policy{}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.policy
}

// Observe records one priced model turn from a root agent and returns what the
// run should do next. It is ObserveClass(costUSD, priced, ClassRoot).
//
// A turn reported with priced=false (its model had no matching rate) is counted
// as unpriced and never advances the ceiling. A negative cost is treated as
// zero. On a nil Guard, or one with no ceiling, Observe always continues.
func (g *Guard) Observe(costUSD float64, priced bool) Decision {
	return g.ObserveClass(costUSD, priced, ClassRoot)
}

// ObserveClass records one priced turn on behalf of class and returns what the
// run should do next. A delegate (ClassDelegate) is stopped at the
// reserve-adjusted ceiling, so it can never spend the share of the ceiling the
// policy holds back for the root agent. The spend counter is shared across
// classes — the reserve is a lower stop line for delegates, not a separate
// budget.
func (g *Guard) ObserveClass(costUSD float64, priced bool, class Class) Decision {
	if g == nil {
		return DecisionContinue
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if !priced {
		g.unpriced++
		return DecisionContinue
	}
	if g.policy.Enabled() {
		if math.IsNaN(costUSD) || costUSD < 0 {
			costUSD = 0
		}
		g.spent += costUSD
		if g.spent >= g.stopLimitLocked(class) {
			if class == ClassRoot && g.policy.Mode == ModePause {
				return DecisionPause
			}
			return DecisionStop
		}
		if g.spent >= g.policy.LimitUSD*g.policy.WarnFraction && !g.warned {
			g.warned = true
			return DecisionWarn
		}
		return DecisionContinue
	}
	if !math.IsNaN(costUSD) && costUSD > 0 {
		g.spent += costUSD
	}
	return DecisionContinue
}

// Spent returns the accumulated priced cost.
func (g *Guard) Spent() float64 {
	if g == nil {
		return 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.spent
}

// Remaining returns the budget left before the ceiling (never negative). A
// disabled policy returns 0.
func (g *Guard) Remaining() float64 {
	return g.RemainingFor(ClassRoot)
}

// RemainingFor returns the budget left before the class's effective ceiling
// (never negative). A disabled policy returns 0.
func (g *Guard) RemainingFor(class Class) float64 {
	if g == nil {
		return 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.policy.Enabled() {
		return 0
	}
	if r := g.stopLimitLocked(class) - g.spent; r > 0 {
		return r
	}
	return 0
}

// stopLimitLocked is the effective ceiling for a class; the caller holds g.mu.
func (g *Guard) stopLimitLocked(class Class) float64 {
	if class == ClassDelegate && g.policy.ReserveFraction > 0 {
		return g.policy.LimitUSD * (1 - g.policy.ReserveFraction)
	}
	return g.policy.LimitUSD
}

// StopLimit returns the effective ceiling a class is stopped at: the full
// LimitUSD for a root agent, or the reserve-adjusted ceiling for a delegate. A
// disabled policy returns 0.
func (g *Guard) StopLimit(class Class) float64 {
	if g == nil {
		return 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.policy.Enabled() {
		return 0
	}
	return g.stopLimitLocked(class)
}

// Raise sets a new ceiling (in the policy's currency) and wakes every waiter
// parked in AwaitBudget. A raise that does not exceed the spend so far leaves
// the run paused: AwaitBudget re-checks and parks again, so a raise is only
// effective when it actually buys more budget. A non-positive or NaN limit is
// ignored. The warning is re-armed because the ceiling moved.
func (g *Guard) Raise(limitUSD float64) {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if math.IsNaN(limitUSD) || limitUSD <= 0 {
		return
	}
	g.policy.LimitUSD = limitUSD
	g.warned = false
	close(g.raised)
	g.raised = make(chan struct{})
}

// Blocked reports whether the run is at or past its root ceiling, i.e. whether
// a pause-mode run is currently parked.
func (g *Guard) Blocked() bool {
	if g == nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.blockedLocked()
}

// blockedLocked reports blocked state; the caller holds g.mu.
func (g *Guard) blockedLocked() bool {
	return g.policy.Enabled() && g.spent >= g.stopLimitLocked(ClassRoot)
}

// Mode returns the normalized ceiling-reached behavior.
func (g *Guard) Mode() Mode {
	if g == nil {
		return ModeStop
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.policy.Mode
}

// AwaitBudget blocks until the run is no longer at its ceiling — because the
// ceiling was raised by Raise, or the policy was disabled — or until ctx ends.
// It returns nil once budget is available, and ctx.Err() otherwise (the caller
// distinguishes a pause window that elapsed from a cancellation). On a nil
// guard or a disabled policy it returns immediately.
func (g *Guard) AwaitBudget(ctx context.Context) error {
	if g == nil {
		return nil
	}
	for {
		g.mu.Lock()
		if !g.blockedLocked() {
			g.mu.Unlock()
			return nil
		}
		raised := g.raised
		g.mu.Unlock()

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-raised:
		}
	}
}

// Unpriced returns how many observed turns could not be priced.
func (g *Guard) Unpriced() int {
	if g == nil {
		return 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.unpriced
}

// ExceededError returns the bounded, client-safe error a caller should surface
// (and match with errors.Is(err, ErrExceeded)) once a run has reached its
// ceiling. All values in the message are Kestrel's own, never model text.
func (g *Guard) ExceededError() error {
	return g.ExceededErrorFor(ClassRoot)
}

// ExceededErrorFor is ExceededError for a class of spender. A delegate stopped
// at its reserve-adjusted ceiling names that ceiling and the run ceiling, so the
// message is never misleading about which limit was reached.
func (g *Guard) ExceededErrorFor(class Class) error {
	if g == nil {
		return ErrExceeded
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	currency := g.policy.Currency
	if currency == "" {
		currency = "USD"
	}
	if class == ClassDelegate && g.policy.ReserveFraction > 0 {
		return fmt.Errorf("%w: estimated spend %.4f %s reached the sub-agent reserve ceiling of %.4f %s (run ceiling %.4f %s)",
			ErrExceeded, g.spent, currency, g.stopLimitLocked(class), currency, g.policy.LimitUSD, currency)
	}
	return fmt.Errorf("%w: estimated spend %.4f %s reached the run ceiling of %.4f %s",
		ErrExceeded, g.spent, currency, g.policy.LimitUSD, currency)
}
