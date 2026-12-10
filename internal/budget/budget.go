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
// knowledge — so its behaviour is deterministic and testable, and the caller
// owns the policy of what "stop" means for a given run.
//
// Honesty: a model with no matching rate cannot be priced, so a turn against an
// unpriced model is counted as unpriced and never stops the run. Silently
// treating an unpriced turn as free would make the ceiling a lie; the doctor
// check exists to tell the operator when a configured ceiling is unenforceable.
package budget

import (
	"errors"
	"fmt"
	"math"
	"sync"
)

// ErrExceeded is the sentinel returned when a run has reached its spend ceiling.
// Callers use errors.Is to recognise the stop as an intentional budget stop
// rather than a crash.
var ErrExceeded = errors.New("run spend limit exceeded")

// DefaultWarnFraction is used when a policy does not set one: warn once the run
// has spent 80% of the ceiling.
const DefaultWarnFraction = 0.8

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
)

// Policy is a spend ceiling. A non-positive LimitUSD means "no ceiling", so the
// zero Policy is inert.
type Policy struct {
	LimitUSD     float64
	WarnFraction float64
	Currency     string
}

// Normalized clamps the warning fraction to a sane range and fills defaults, so
// callers that display the policy (e.g. the doctor check) show the values that
// will actually be applied.
func (p Policy) Normalized() Policy {
	f := p.WarnFraction
	if math.IsNaN(f) || f <= 0 || f > 1 {
		f = DefaultWarnFraction
	}
	p.WarnFraction = f
	return p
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
}

// NewGuard builds a Guard for a policy, normalizing the warning fraction.
func NewGuard(p Policy) *Guard {
	return &Guard{policy: p.Normalized()}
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

// Observe records one priced model turn and returns what the run should do next.
//
// A turn reported with priced=false (its model had no matching rate) is counted
// as unpriced and never advances the ceiling. A negative cost is treated as
// zero. On a nil Guard, or one with no ceiling, Observe always continues.
func (g *Guard) Observe(costUSD float64, priced bool) Decision {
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
		if g.spent >= g.policy.LimitUSD {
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
	if g == nil {
		return 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.policy.Enabled() {
		return 0
	}
	if r := g.policy.LimitUSD - g.spent; r > 0 {
		return r
	}
	return 0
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
	if g == nil {
		return ErrExceeded
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	currency := g.policy.Currency
	if currency == "" {
		currency = "USD"
	}
	return fmt.Errorf("%w: estimated spend %.4f %s reached the run ceiling of %.4f %s",
		ErrExceeded, g.spent, currency, g.policy.LimitUSD, currency)
}
