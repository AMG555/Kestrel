package multiagent

import (
	"context"
	"sync"
	"time"
)

// RunEvent reports a finished agent run to a RunObserver. It carries only how
// the run ended and which conversation/project it belonged to — never finding
// text or tool output — so an observer that forwards it off-host forwards a
// status, not engagement detail.
type RunEvent struct {
	ConversationID string
	ProjectID      string
	// Status is "completed" for a clean terminal state or "failed" when the run
	// ended with an error.
	Status string
	// Error is the run's terminal error text, empty on success.
	Error string
	// Duration is how long the run took end to end.
	Duration time.Duration
	At       time.Time
}

// RunObserver observes finished agent runs so an embedder can react to them —
// most usefully by delivering an outbound notification. It mirrors the tool
// lifecycle seam: an implementation must be cheap and must not block, because
// OnRunFinish runs on the run's teardown path. A nil observer is a no-op and a
// panicking observer is contained.
type RunObserver interface {
	OnRunFinish(RunEvent)
}

type runObserverCtxKey struct{}

var (
	runObserverMu      sync.RWMutex
	runObserverDefault RunObserver
)

// SetRunObserver installs the process-wide run observer (nil clears it).
func SetRunObserver(o RunObserver) {
	runObserverMu.Lock()
	runObserverDefault = o
	runObserverMu.Unlock()
}

// WithRunObserver injects a run observer scoped to one context. It takes
// precedence over the process-wide observer for runs started on that context,
// so a caller can scope observations to a single run.
func WithRunObserver(ctx context.Context, o RunObserver) context.Context {
	if ctx == nil || o == nil {
		return ctx
	}
	return context.WithValue(ctx, runObserverCtxKey{}, o)
}

// NotifyRunFinish reports a finished run to the context observer if one is set,
// otherwise to the process-wide observer. It is a no-op when neither is set, and
// a panicking observer is contained so it can never break run teardown.
func NotifyRunFinish(ctx context.Context, ev RunEvent) {
	if ev.At.IsZero() {
		ev.At = time.Now()
	}
	observer := runObserverFromContext(ctx)
	if observer == nil {
		observer = currentRunObserver()
	}
	if observer == nil {
		return
	}
	defer func() { _ = recover() }()
	observer.OnRunFinish(ev)
}

// notifyRunFinish derives a RunEvent from a run's terminal error and reports it.
func notifyRunFinish(ctx context.Context, conversationID, projectID string, runErr error, started time.Time) {
	status := "completed"
	errText := ""
	if runErr != nil {
		status = "failed"
		errText = runErr.Error()
	}
	NotifyRunFinish(ctx, RunEvent{
		ConversationID: conversationID,
		ProjectID:      projectID,
		Status:         status,
		Error:          errText,
		Duration:       time.Since(started),
		At:             time.Now(),
	})
}

func runObserverFromContext(ctx context.Context) RunObserver {
	if ctx == nil {
		return nil
	}
	if o, ok := ctx.Value(runObserverCtxKey{}).(RunObserver); ok {
		return o
	}
	return nil
}

func currentRunObserver() RunObserver {
	runObserverMu.RLock()
	defer runObserverMu.RUnlock()
	return runObserverDefault
}
