// Package quiescence implements Kestrel's run-level quiescence (idle
// auto-complete) watchdog.
//
// A long agent run can go silent without reaching a terminal state: a wedged
// model call, a deadlocked orchestration, or a stalled worker that escaped the
// per-tool timeouts. The watcher answers the operational question "when do we
// stop?" by declaring a run quiescent once it has had no activity and no work
// in flight for a configured idle window.
//
// The watcher deliberately records two independent facts:
//
//   - Verdict: whether the run is quiescent (silent + nothing in flight).
//   - Progress: whether the run had completed at least one unit of work.
//
// A quiescent run that never completed any work is a stalled run and must never
// be presented as a clean one; IncompleteReason maps that case onto the closed
// runstate vocabulary. The verdict never mutates an operator's or an agent's own
// judgement — it is an additional signal, not a replacement.
//
// All time is read through an injectable clock so tests are deterministic.
package quiescence

import (
	"sync"
	"time"

	"kestrel/internal/runstate"
)

// Verdict is the closed-vocabulary outcome of a quiescence check.
type Verdict string

const (
	// VerdictActive means the run is working, or was active within the idle
	// window, or still has work in flight.
	VerdictActive Verdict = "active"
	// VerdictQuiescent means the run has been silent for the whole idle window
	// with no work in flight.
	VerdictQuiescent Verdict = "quiescent"
)

// Progress is the closed-vocabulary progress classification at quiescence.
type Progress string

const (
	// ProgressMade means the run completed at least MinCompleted work units.
	ProgressMade Progress = "made"
	// ProgressNone means the run completed no work units (a stalled run).
	ProgressNone Progress = "none"
)

// Snapshot is an immutable view of a run's activity at one instant.
type Snapshot struct {
	// Enabled reports whether a positive idle window was configured. A disabled
	// watcher is never quiescent.
	Enabled bool `json:"enabled"`
	// Verdict is Active or Quiescent.
	Verdict Verdict `json:"verdict"`
	// Progress is Made or None.
	Progress Progress `json:"progress"`
	// InFlight is the number of work units currently running.
	InFlight int `json:"inFlight"`
	// Completed is the number of work units completed so far.
	Completed int `json:"completed"`
	// IdleWindow is the configured silence window (zero when disabled).
	IdleWindow time.Duration `json:"idleWindow"`
	// IdleFor is how long the run has been silent, clamped to >= 0.
	IdleFor time.Duration `json:"idleFor"`
	// StartedAt is when the watcher was created.
	StartedAt time.Time `json:"startedAt"`
	// LastActivity is the timestamp of the most recent recorded activity.
	LastActivity time.Time `json:"lastActivity"`
}

// Quiescent reports whether the run has been declared quiescent.
func (s Snapshot) Quiescent() bool { return s.Verdict == VerdictQuiescent }

// Stalled reports whether the run is quiescent without having made progress.
func (s Snapshot) Stalled() bool {
	return s.Quiescent() && s.Progress == ProgressNone
}

// IncompleteReason maps a stalled (quiescent, no-progress) snapshot onto the
// closed runstate vocabulary. It returns false for any other state, so callers
// never record a quiescence reason for a run that is merely idle between steps.
func (s Snapshot) IncompleteReason() (runstate.Code, bool) {
	if !s.Stalled() {
		return "", false
	}
	return runstate.CodeRunStalled, true
}

// Options configures a Watcher.
type Options struct {
	// IdleWindow is the silence window that declares a run quiescent. A value
	// <= 0 disables the watcher.
	IdleWindow time.Duration
	// MinCompleted is how many completed work units count as progress; values
	// < 1 are treated as 1.
	MinCompleted int
	// Clock is the time source; nil uses time.Now.
	Clock func() time.Time
}

// Watcher tracks one run's activity and in-flight work.
//
// It is safe for concurrent use. A zero-value Watcher is disabled.
type Watcher struct {
	mu           sync.Mutex
	idleWindow   time.Duration
	minCompleted int
	clock        func() time.Time
	started      time.Time
	lastActivity time.Time
	inflight     map[string]struct{}
	completed    int
}

// New returns a watcher for one run. Begin/End, Touch and Done may be called
// from any goroutine.
func New(opts Options) *Watcher {
	clock := opts.Clock
	if clock == nil {
		clock = time.Now
	}
	minCompleted := opts.MinCompleted
	if minCompleted < 1 {
		minCompleted = 1
	}
	now := clock()
	return &Watcher{
		idleWindow:   opts.IdleWindow,
		minCompleted: minCompleted,
		clock:        clock,
		started:      now,
		lastActivity: now,
		inflight:     make(map[string]struct{}),
	}
}

// Enabled reports whether the watcher has a positive idle window.
func (w *Watcher) Enabled() bool {
	if w == nil {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.idleWindow > 0
}

// Begin marks a unit of work as in flight. id must be stable so the matching
// End can release it; a repeated id for the same work is a no-op. It also
// counts as activity.
func (w *Watcher) Begin(id string) {
	if w == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.lastActivity = w.clock()
	if id == "" {
		return
	}
	w.inflight[id] = struct{}{}
}

// End clears a unit of work previously passed to Begin. Unknown ids and
// repeated Ends are ignored, so cross-contamination between concurrent runs
// cannot underflow the counter. It also counts as activity.
func (w *Watcher) End(id string) {
	if w == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.lastActivity = w.clock()
	if id == "" {
		return
	}
	delete(w.inflight, id)
}

// Touch records activity without completing a work unit (a model turn, a
// streamed token, a tool-call notification).
func (w *Watcher) Touch() {
	if w == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.lastActivity = w.clock()
}

// Done records activity and one completed unit of work.
func (w *Watcher) Done() {
	if w == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.lastActivity = w.clock()
	w.completed++
}

// InFlight reports how many work units are currently running.
func (w *Watcher) InFlight() int {
	if w == nil {
		return 0
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.inflight)
}

// Snapshot evaluates the run at the current clock time.
func (w *Watcher) Snapshot() Snapshot {
	if w == nil {
		return Snapshot{Verdict: VerdictActive, Progress: ProgressNone}
	}
	return w.SnapshotAt(w.clock())
}

// SnapshotAt evaluates the run at an explicit instant. It is the deterministic
// entry point used by tests.
func (w *Watcher) SnapshotAt(now time.Time) Snapshot {
	if w == nil {
		return Snapshot{Verdict: VerdictActive, Progress: ProgressNone}
	}
	w.mu.Lock()
	defer w.mu.Unlock()

	s := Snapshot{
		Enabled:      w.idleWindow > 0,
		InFlight:     len(w.inflight),
		Completed:    w.completed,
		IdleWindow:   w.idleWindow,
		StartedAt:    w.started,
		LastActivity: w.lastActivity,
	}
	idle := now.Sub(w.lastActivity)
	if idle < 0 {
		// Guard against a caller clock that runs behind the activity clock.
		idle = 0
	}
	s.IdleFor = idle
	if w.completed >= w.minCompleted {
		s.Progress = ProgressMade
	} else {
		s.Progress = ProgressNone
	}
	if s.Enabled && len(w.inflight) == 0 && idle >= w.idleWindow {
		s.Verdict = VerdictQuiescent
	} else {
		s.Verdict = VerdictActive
	}
	return s
}
