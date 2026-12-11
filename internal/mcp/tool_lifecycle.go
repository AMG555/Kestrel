package mcp

import (
	"context"
	"strings"
	"time"

	"go.uber.org/zap"
)

// ToolLifecyclePhase names the point in a tool execution's life a lifecycle
// event reports.
type ToolLifecyclePhase string

const (
	// ToolLifecycleStart fires when an execution leaves the queue and begins
	// running, so a long tool is legible while it runs rather than only after
	// it is the operator's turn to read the result.
	ToolLifecycleStart ToolLifecyclePhase = "start"
	// ToolLifecycleDone fires when an execution reaches a terminal state in
	// which the tool actually ran (completed, failed, cancelled, hard_timeout).
	ToolLifecycleDone ToolLifecyclePhase = "done"
	// ToolLifecycleSkip fires when a call is refused by policy — the tool guard
	// blocks it — and therefore never ran. A skip is deliberately distinct from
	// a failure: the tool did not fail, it was not allowed to start.
	ToolLifecycleSkip ToolLifecyclePhase = "skip"
)

// ToolLifecycleEvent is one legible lifecycle observation about a tool run.
type ToolLifecycleEvent struct {
	Phase          ToolLifecyclePhase
	ExecutionID    string
	ToolName       string
	Status         string
	ConversationID string
	// Duration is how long the execution ran, set for done and skip when known.
	Duration time.Duration
	// Reason explains a skip (the policy refusal) or carries a failure message.
	Reason string
	At     time.Time
}

// ToolLifecycleObserver observes the lifecycle of tool executions so a caller
// can render long runs legibly (start, done with a duration, or skip with the
// reason). Hooks are invoked on the execution path and may run concurrently:
// an implementation must be cheap, must not block, and must not assume it owns
// the calling goroutine. A nil observer is a no-op, and a panicking hook is
// contained so it can never break the execution path.
type ToolLifecycleObserver interface {
	OnStart(ToolLifecycleEvent)
	OnDone(ToolLifecycleEvent)
	OnSkip(ToolLifecycleEvent)
}

type toolLifecycleObserverCtxKey struct{}

// WithToolLifecycleObserver injects a lifecycle observer into ctx so every tool
// execution on that context reports its start/done/skip to it. A per-run
// observer set here takes precedence over an observer configured on the server,
// so a caller can scope observations to one run. A nil observer leaves ctx
// unchanged.
func WithToolLifecycleObserver(ctx context.Context, obs ToolLifecycleObserver) context.Context {
	if ctx == nil || obs == nil {
		return ctx
	}
	return context.WithValue(ctx, toolLifecycleObserverCtxKey{}, obs)
}

// ToolLifecycleObserverFromContext retrieves the lifecycle observer from ctx
// (nil when none is set).
func ToolLifecycleObserverFromContext(ctx context.Context) ToolLifecycleObserver {
	if ctx == nil {
		return nil
	}
	v, _ := ctx.Value(toolLifecycleObserverCtxKey{}).(ToolLifecycleObserver)
	return v
}

// dispatchToolLifecycle invokes the phase hook for ev on obs, containing any
// panic so an observer bug cannot break a tool run.
func dispatchToolLifecycle(obs ToolLifecycleObserver, ev ToolLifecycleEvent) {
	if obs == nil {
		return
	}
	defer func() { _ = recover() }()
	switch ev.Phase {
	case ToolLifecycleStart:
		obs.OnStart(ev)
	case ToolLifecycleSkip:
		obs.OnSkip(ev)
	default:
		obs.OnDone(ev)
	}
}

// LoggingToolLifecycleObserver returns the default observer: it writes one
// legible line per phase, so a headless or CI run shows what a long tool is
// doing without a UI — a start line when it begins, a done line carrying the
// outcome and duration, and a skip line naming why a requested tool was
// refused.
func LoggingToolLifecycleObserver(logger *zap.Logger) ToolLifecycleObserver {
	if logger == nil {
		logger = zap.NewNop()
	}
	return loggingToolLifecycleObserver{logger: logger}
}

type loggingToolLifecycleObserver struct{ logger *zap.Logger }

func (o loggingToolLifecycleObserver) OnStart(ev ToolLifecycleEvent) {
	o.logger.Info("tool started", toolLifecycleFields(ev)...)
}

func (o loggingToolLifecycleObserver) OnDone(ev ToolLifecycleEvent) {
	o.logger.Info("tool finished", toolLifecycleFields(ev)...)
}

func (o loggingToolLifecycleObserver) OnSkip(ev ToolLifecycleEvent) {
	o.logger.Warn("tool skipped", toolLifecycleFields(ev)...)
}

func toolLifecycleFields(ev ToolLifecycleEvent) []zap.Field {
	fields := []zap.Field{
		zap.String("phase", string(ev.Phase)),
		zap.String("tool", strings.TrimSpace(ev.ToolName)),
		zap.String("executionId", strings.TrimSpace(ev.ExecutionID)),
	}
	if s := strings.TrimSpace(ev.Status); s != "" {
		fields = append(fields, zap.String("status", s))
	}
	if ev.Duration > 0 {
		fields = append(fields, zap.Duration("duration", ev.Duration.Round(time.Millisecond)))
	}
	if c := strings.TrimSpace(ev.ConversationID); c != "" {
		fields = append(fields, zap.String("conversationId", c))
	}
	if r := strings.TrimSpace(ev.Reason); r != "" {
		fields = append(fields, zap.String("reason", r))
	}
	return fields
}
