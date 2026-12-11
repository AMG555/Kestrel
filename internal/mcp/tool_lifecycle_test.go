package mcp

import (
	"context"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

// recordingLifecycleObserver captures lifecycle events for assertions.
type recordingLifecycleObserver struct {
	mu     sync.Mutex
	events []ToolLifecycleEvent
}

func (r *recordingLifecycleObserver) record(ev ToolLifecycleEvent) {
	r.mu.Lock()
	r.events = append(r.events, ev)
	r.mu.Unlock()
}

func (r *recordingLifecycleObserver) OnStart(ev ToolLifecycleEvent) { r.record(ev) }
func (r *recordingLifecycleObserver) OnDone(ev ToolLifecycleEvent)  { r.record(ev) }
func (r *recordingLifecycleObserver) OnSkip(ev ToolLifecycleEvent)  { r.record(ev) }

func (r *recordingLifecycleObserver) snapshot() []ToolLifecycleEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]ToolLifecycleEvent(nil), r.events...)
}

func TestCallToolEmitsStartAndDoneLifecycle(t *testing.T) {
	server := NewServerWithStorage(zap.NewNop(), newInMemoryMonitorStorage())
	server.RegisterTool(Tool{Name: "scan"}, func(context.Context, map[string]interface{}) (*ToolResult, error) {
		return &ToolResult{Content: []Content{{Type: "text", Text: "ok"}}}, nil
	})

	rec := &recordingLifecycleObserver{}
	ctx := WithToolLifecycleObserver(context.Background(), rec)
	if _, _, err := server.CallTool(ctx, "scan", map[string]interface{}{"target": "example.org"}); err != nil {
		t.Fatalf("CallTool: %v", err)
	}

	events := rec.snapshot()
	if len(events) != 2 {
		t.Fatalf("expected 2 lifecycle events (start, done), got %d: %+v", len(events), events)
	}
	if events[0].Phase != ToolLifecycleStart {
		t.Fatalf("first event phase = %q, want start", events[0].Phase)
	}
	if events[1].Phase != ToolLifecycleDone {
		t.Fatalf("second event phase = %q, want done", events[1].Phase)
	}
	if events[1].Status != ToolExecutionStatusCompleted {
		t.Fatalf("done status = %q, want completed", events[1].Status)
	}
	if events[0].ExecutionID == "" || events[0].ExecutionID != events[1].ExecutionID {
		t.Fatalf("lifecycle events must share one execution id: %+v", events)
	}
}

// TestCallToolEmitsSkipNotDoneForBlockedCall pins the semantic split: a call the
// guard refuses never ran, so it is a skip carrying the reason — not a done.
func TestCallToolEmitsSkipNotDoneForBlockedCall(t *testing.T) {
	server := NewServerWithStorage(zap.NewNop(), newInMemoryMonitorStorage())
	server.SetToolGuard(testToolGuard(t, true))
	server.RegisterTool(Tool{Name: "scan"}, func(context.Context, map[string]interface{}) (*ToolResult, error) {
		t.Fatal("handler ran for a blocked target")
		return nil, nil
	})

	rec := &recordingLifecycleObserver{}
	ctx := WithToolLifecycleObserver(context.Background(), rec)
	if _, _, err := server.CallTool(ctx, "scan", map[string]interface{}{"target": "https://agency.gov.cn"}); err != nil {
		t.Fatalf("CallTool: %v", err)
	}

	events := rec.snapshot()
	if len(events) != 2 {
		t.Fatalf("expected 2 lifecycle events (start, skip), got %d: %+v", len(events), events)
	}
	if events[1].Phase != ToolLifecycleSkip {
		t.Fatalf("terminal phase = %q, want skip", events[1].Phase)
	}
	if events[1].Status != ToolExecutionStatusBlocked {
		t.Fatalf("skip status = %q, want blocked", events[1].Status)
	}
	if events[1].Reason == "" {
		t.Fatalf("skip must carry the refusal reason: %+v", events[1])
	}
}

// TestPerRunObserverOverridesServerDefault pins the precedence: an observer
// injected on the run's context wins over the server-wide default.
func TestPerRunObserverOverridesServerDefault(t *testing.T) {
	server := NewServerWithStorage(zap.NewNop(), newInMemoryMonitorStorage())
	server.RegisterTool(Tool{Name: "scan"}, func(context.Context, map[string]interface{}) (*ToolResult, error) {
		return &ToolResult{Content: []Content{{Type: "text", Text: "ok"}}}, nil
	})

	defaultObs := &recordingLifecycleObserver{}
	server.SetToolLifecycleObserver(defaultObs)
	runObs := &recordingLifecycleObserver{}
	ctx := WithToolLifecycleObserver(context.Background(), runObs)

	if _, _, err := server.CallTool(ctx, "scan", nil); err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	if got := len(runObs.snapshot()); got != 2 {
		t.Fatalf("per-run observer saw %d events, want 2", got)
	}
	if got := len(defaultObs.snapshot()); got != 0 {
		t.Fatalf("default observer should not fire when a per-run observer is set, saw %d", got)
	}

	// Without a per-run observer the default fires.
	if _, _, err := server.CallTool(context.Background(), "scan", nil); err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	if got := len(defaultObs.snapshot()); got != 2 {
		t.Fatalf("default observer saw %d events, want 2", got)
	}
}

// TestLoggingLifecycleObserverEmitsLegibleLines pins the default observer: a
// start line, a done line carrying the duration, and a warning for a skip.
func TestLoggingLifecycleObserverEmitsLegibleLines(t *testing.T) {
	core, logs := observer.New(zapcore.InfoLevel)
	obs := LoggingToolLifecycleObserver(zap.New(core))

	obs.OnStart(ToolLifecycleEvent{ToolName: "nmap", ExecutionID: "e1"})
	obs.OnDone(ToolLifecycleEvent{ToolName: "nmap", ExecutionID: "e1", Status: "completed", Duration: 12 * time.Second})
	obs.OnSkip(ToolLifecycleEvent{ToolName: "sqlmap", ExecutionID: "e2", Status: "blocked", Reason: "out of scope"})

	entries := logs.All()
	if len(entries) != 3 {
		t.Fatalf("expected 3 log lines, got %d: %+v", len(entries), entries)
	}
	if entries[1].Message != "tool finished" {
		t.Fatalf("done message = %q, want tool finished", entries[1].Message)
	}
	if got := entries[1].ContextMap()["duration"]; got != 12*time.Second {
		t.Fatalf("done line duration = %v, want 12s", got)
	}
	if entries[2].Level != zapcore.WarnLevel {
		t.Fatalf("skip line level = %v, want warn", entries[2].Level)
	}
	if got := entries[2].ContextMap()["reason"]; got != "out of scope" {
		t.Fatalf("skip line reason = %v, want out of scope", got)
	}
}

// TestBeginFinishEmitsLifecycleForNonCallToolPath pins coverage of the Eino /
// filesystem path, which records executions through Begin/Finish rather than
// CallTool.
func TestBeginFinishEmitsLifecycleForNonCallToolPath(t *testing.T) {
	server := NewServerWithStorage(zap.NewNop(), newInMemoryMonitorStorage())
	rec := &recordingLifecycleObserver{}
	server.SetToolLifecycleObserver(rec)

	ctx := context.Background()
	id := server.BeginToolExecution(ctx, "nmap", map[string]interface{}{"target": "example.org"})
	server.FinishToolExecution(ctx, id, "nmap", nil, "open ports", nil)

	events := rec.snapshot()
	if len(events) != 2 {
		t.Fatalf("expected 2 lifecycle events, got %d: %+v", len(events), events)
	}
	if events[0].Phase != ToolLifecycleStart || events[1].Phase != ToolLifecycleDone {
		t.Fatalf("unexpected phases: %+v", events)
	}
	if events[1].ExecutionID != id {
		t.Fatalf("done event execution id = %q, want %q", events[1].ExecutionID, id)
	}
}

// TestPanickingLifecycleObserverIsContained pins that an observer bug cannot
// break a tool run.
func TestPanickingLifecycleObserverIsContained(t *testing.T) {
	server := NewServerWithStorage(zap.NewNop(), newInMemoryMonitorStorage())
	server.RegisterTool(Tool{Name: "scan"}, func(context.Context, map[string]interface{}) (*ToolResult, error) {
		return &ToolResult{Content: []Content{{Type: "text", Text: "ok"}}}, nil
	})
	ctx := WithToolLifecycleObserver(context.Background(), panickingLifecycleObserver{})
	result, _, err := server.CallTool(ctx, "scan", nil)
	if err != nil || result == nil || result.IsError {
		t.Fatalf("a panicking observer broke the tool run: result=%#v err=%v", result, err)
	}
}

type panickingLifecycleObserver struct{}

func (panickingLifecycleObserver) OnStart(ToolLifecycleEvent) { panic("boom") }
func (panickingLifecycleObserver) OnDone(ToolLifecycleEvent)  { panic("boom") }
func (panickingLifecycleObserver) OnSkip(ToolLifecycleEvent)  { panic("boom") }
