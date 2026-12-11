// Package runbudget tracks the live budget guard of each running scan so an
// operator can raise one's ceiling and resume a paused run.
//
// A spend guard (internal/budget) is deliberately pure and per-run: nothing
// outside the run holds a reference to it. When a run is configured to pause
// rather than stop at its ceiling, the operator needs a rendezvous to hand it
// more budget after reviewing the spend — this package is that rendezvous. A run
// registers its guard under its conversation id when it starts and removes it
// when it finishes; a resume request looks the guard up, raises the ceiling and
// wakes the run parked in Guard.AwaitBudget.
//
// The registry holds no policy of its own: it never decides how much more budget
// is reasonable. It is a bounded, in-process map of active runs, and a run that
// has finished is gone from it, so a stale resume cannot raise a ceiling that no
// longer exists.
package runbudget

import (
	"sort"
	"strings"
	"sync"

	"kestrel/internal/budget"
)

// State is a point-in-time view of one run's budget guard.
type State struct {
	RunID    string  `json:"run_id"`
	LimitUSD float64 `json:"limit_usd"`
	SpentUSD float64 `json:"spent_usd"`
	Currency string  `json:"currency,omitempty"`
	Mode     string  `json:"mode"`
	// Paused is true while the run is parked at its ceiling waiting for a raise.
	Paused bool `json:"paused"`
}

var (
	mu   sync.RWMutex
	runs = map[string]*budget.Guard{}
)

// Register records guard as the live budget guard of runID and returns a
// function that removes it. A nil guard, or an empty run id, registers nothing
// and the returned function is a no-op, so a caller can register
// unconditionally and defer the result.
func Register(runID string, guard *budget.Guard) func() {
	runID = strings.TrimSpace(runID)
	if runID == "" || guard == nil {
		return func() {}
	}
	mu.Lock()
	runs[runID] = guard
	mu.Unlock()
	return func() {
		mu.Lock()
		// Only remove the guard we installed: a later run reusing the same id
		// must not be unmapped by the earlier run's deferred cleanup.
		if cur, ok := runs[runID]; ok && cur == guard {
			delete(runs, runID)
		}
		mu.Unlock()
	}
}

// Resume raises runID's ceiling to limitUSD and returns its state afterwards.
// found is false when no run with that id is active (it finished, or never had a
// ceiling). A limitUSD that does not exceed the run's spend leaves it paused, so
// the caller can report that the raise was not enough.
func Resume(runID string, limitUSD float64) (state State, found bool) {
	runID = strings.TrimSpace(runID)
	if runID == "" {
		return State{}, false
	}
	mu.RLock()
	guard, ok := runs[runID]
	mu.RUnlock()
	if !ok || guard == nil {
		return State{}, false
	}
	guard.Raise(limitUSD)
	return stateOf(runID, guard), true
}

// List returns a snapshot of every active run's guard, sorted by run id so the
// order is deterministic.
func List() []State {
	mu.RLock()
	defer mu.RUnlock()
	out := make([]State, 0, len(runs))
	for id, guard := range runs {
		out = append(out, stateOf(id, guard))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RunID < out[j].RunID })
	return out
}

// Paused returns only the active runs currently parked at their ceiling.
func Paused() []State {
	var out []State
	for _, s := range List() {
		if s.Paused {
			out = append(out, s)
		}
	}
	return out
}

func stateOf(runID string, guard *budget.Guard) State {
	p := guard.Policy()
	return State{
		RunID:    runID,
		LimitUSD: p.LimitUSD,
		SpentUSD: guard.Spent(),
		Currency: p.Currency,
		Mode:     string(p.Mode),
		Paused:   guard.Mode() == budget.ModePause && guard.Blocked(),
	}
}
