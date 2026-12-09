package security

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// Reverse-order cleanup registry.
//
// A task run changes state it does not own: it starts listeners, writes files,
// provisions objects, opens tunnels. When the run ends — cleanly, on failure, on
// cancel, or on timeout — that state must be undone, and it must be undone even
// though the run's own context is already cancelled. The registry implements the
// "register the undo before executing the action" pattern: the caller records a
// teardown *first*, then acts, so a crash between the two still unwinds. Undos
// run in reverse registration order (last registered, first run) on a detached,
// deadline-bounded context, so one stuck teardown cannot hold a finished task
// open and cancellation never skips cleanup.
//
// The registry is scoped to a ProcessScope, which is the task's teardown owner:
// ProcessScope.Close seals the scope, reaps processes, then drains the registry.
// A cleanup must be a real undo — a hook that merely flips a status flag is a
// trusted no-op and does not belong here.

// ErrCleanupNeedsTask is returned when a cleanup is registered outside a managed
// task. Callers that best-effort record an undo may ignore it: the action simply
// has no task-scoped teardown to attach to.
var ErrCleanupNeedsTask = errors.New("cleanup registration requires a managed task")

var (
	// defaultCleanupTimeout bounds a single undo so a hung teardown cannot stall
	// task completion.
	defaultCleanupTimeout = 5 * time.Second
	// cleanupBudget bounds the whole registry drain, so N stuck undos cost at
	// most this much, not N timeouts.
	cleanupBudget = 20 * time.Second
)

// CleanupFunc undoes one task action. It is handed a detached, deadline-bounded
// context: it must never be derived from the task's own context, which is
// already cancelled by the time teardown runs.
type CleanupFunc func(ctx context.Context) error

type cleanupEntry struct {
	id   uint64
	name string
	fn   CleanupFunc
}

// RegisterCleanup records an undo for an action that created state, to run in
// reverse registration order when the task ends. Register *before* performing
// the action so an interrupted action is still unwound.
//
// The returned function removes the entry without running it and is safe to call
// more than once. Use it when the action's effects have already been undone (for
// example the agent explicitly stopped the listener) to avoid a redundant
// teardown; leaving the entry in place is also safe, so the teardown should be
// written to be idempotent regardless.
func RegisterCleanup(ctx context.Context, name string, fn CleanupFunc) (func(), error) {
	scope := ProcessScopeFromContext(ctx)
	if scope == nil {
		return func() {}, ErrCleanupNeedsTask
	}
	if fn == nil {
		return func() {}, errors.New("cleanup function is required")
	}
	return scope.registerCleanup(name, fn)
}

func (s *ProcessScope) registerCleanup(name string, fn CleanupFunc) (func(), error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return func() {}, ErrProcessScopeClosed
	}
	s.cleanupSeq++
	entry := cleanupEntry{id: s.cleanupSeq, name: name, fn: fn}
	s.cleanups = append(s.cleanups, entry)
	s.mu.Unlock()

	var once sync.Once
	unregister := func() {
		once.Do(func() {
			s.mu.Lock()
			for i, e := range s.cleanups {
				if e.id == entry.id {
					s.cleanups = append(s.cleanups[:i], s.cleanups[i+1:]...)
					break
				}
			}
			s.mu.Unlock()
		})
	}
	return unregister, nil
}

// drainCleanups runs every registered undo exactly once, in reverse order, on a
// detached context. It drains the slice up front, so a repeated Close cannot run
// an undo twice. Failures are joined: one broken undo does not stop the rest.
func (s *ProcessScope) drainCleanups() error {
	s.mu.Lock()
	entries := s.cleanups
	s.cleanups = nil
	s.mu.Unlock()

	if len(entries) == 0 {
		return nil
	}

	deadline := time.Now().Add(cleanupBudget)
	var errs []error
	for i := len(entries) - 1; i >= 0; i-- {
		e := entries[i]
		remaining := time.Until(deadline)
		if remaining <= 0 {
			errs = append(errs, fmt.Errorf("cleanup %q skipped: teardown budget exhausted", e.name))
			continue
		}
		timeout := defaultCleanupTimeout
		if remaining < timeout {
			timeout = remaining
		}
		if err := runCleanup(e, timeout); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func runCleanup(e cleanupEntry, timeout time.Duration) (err error) {
	// Detached by construction: the task context is already cancelled when
	// teardown runs, so deriving from it would silently skip every undo.
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("cleanup %q panicked: %v", e.name, r)
		}
	}()
	if err = e.fn(ctx); err != nil {
		return fmt.Errorf("cleanup %q: %w", e.name, err)
	}
	return nil
}

// cleanupCount reports how many undos are still registered. Used by tests and
// diagnostics; it is not part of the teardown contract.
func (s *ProcessScope) cleanupCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.cleanups)
}
