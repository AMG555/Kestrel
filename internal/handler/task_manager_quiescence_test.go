package handler

import (
	"strings"
	"testing"
	"time"

	"kestrel/internal/runstate"
)

func startQuiescenceTestTask(t *testing.T, m *AgentTaskManager, conv string) {
	t.Helper()
	if _, err := m.StartTask(conv, "test message", func(error) {}); err != nil {
		t.Fatalf("StartTask: %v", err)
	}
	t.Cleanup(func() { m.Shutdown() })
}

func readTaskEvent(t *testing.T, ch <-chan []byte, wait time.Duration) string {
	t.Helper()
	select {
	case line := <-ch:
		return string(line)
	case <-time.After(wait):
		t.Fatalf("timed out waiting for a task event")
		return ""
	}
}

func TestQuiescenceReportsAndStopsStalledRun(t *testing.T) {
	m := NewAgentTaskManager()
	m.SetQuiescence(20*time.Millisecond, true)
	bus := NewTaskEventBus()
	m.SetTaskEventBus(bus)

	conv := "conv-quiescence-stall"
	startQuiescenceTestTask(t, m, conv)
	sub, ch := bus.Subscribe(conv)
	defer bus.Unsubscribe(conv, sub)

	time.Sleep(40 * time.Millisecond)
	m.checkQuiescence()

	line := readTaskEvent(t, ch, time.Second)
	if !strings.Contains(line, `"quiescence"`) {
		t.Fatalf("expected a quiescence event, got %s", line)
	}
	if !strings.Contains(line, string(runstate.CodeRunStalled)) {
		t.Fatalf("expected the run_stalled reason, got %s", line)
	}
	if !m.QuiescenceStalled(conv) {
		t.Fatalf("a stalled run must be flagged so it is never reported clean")
	}
	if got := m.GetTaskSnapshot(conv); got == nil || got.Quiescence != string(runstate.CodeRunStalled) {
		t.Fatalf("snapshot must expose the quiescence reason, got %+v", got)
	}

	// The watcher fires once per run.
	if task := m.GetTask(conv); task == nil || !task.quiescenceFired {
		t.Fatalf("watcher must be marked as fired")
	}
}

func TestQuiescenceReportOnlyDoesNotStop(t *testing.T) {
	m := NewAgentTaskManager()
	m.SetQuiescence(20*time.Millisecond, false)
	bus := NewTaskEventBus()
	m.SetTaskEventBus(bus)

	conv := "conv-quiescence-report"
	startQuiescenceTestTask(t, m, conv)
	sub, ch := bus.Subscribe(conv)
	defer bus.Unsubscribe(conv, sub)

	time.Sleep(40 * time.Millisecond)
	m.checkQuiescence()

	line := readTaskEvent(t, ch, time.Second)
	if !strings.Contains(line, `"quiescence"`) {
		t.Fatalf("expected a quiescence event, got %s", line)
	}
	if m.QuiescenceStalled(conv) {
		t.Fatalf("report-only mode must not mark the run stalled")
	}
	if task := m.GetTask(conv); task == nil || task.Status != "running" {
		t.Fatalf("report-only mode must leave the task running, got %+v", task)
	}
}

func TestQuiescenceOnlyTracksProgressedRunAsComplete(t *testing.T) {
	m := NewAgentTaskManager()
	m.SetQuiescence(20*time.Millisecond, true)
	bus := NewTaskEventBus()
	m.SetTaskEventBus(bus)

	conv := "conv-quiescence-progress"
	startQuiescenceTestTask(t, m, conv)
	sub, ch := bus.Subscribe(conv)
	defer bus.Unsubscribe(conv, sub)

	m.NoteCompletedWork(conv)
	time.Sleep(40 * time.Millisecond)
	m.checkQuiescence()

	line := readTaskEvent(t, ch, time.Second)
	if strings.Contains(line, string(runstate.CodeRunStalled)) {
		t.Fatalf("a run that completed work must not be reported stalled: %s", line)
	}
	if m.QuiescenceStalled(conv) {
		t.Fatalf("a run that completed work must not be stopped as stalled")
	}
	if task := m.GetTask(conv); task == nil || task.Status != "running" {
		t.Fatalf("a productive run must keep running, got %+v", task)
	}
}

func TestQuiescenceHeldOffByInFlightTool(t *testing.T) {
	m := NewAgentTaskManager()
	m.SetQuiescence(20*time.Millisecond, true)
	bus := NewTaskEventBus()
	m.SetTaskEventBus(bus)

	conv := "conv-quiescence-inflight"
	startQuiescenceTestTask(t, m, conv)
	sub, ch := bus.Subscribe(conv)
	defer bus.Unsubscribe(conv, sub)

	m.RegisterRunningTool(conv, "exec-1")
	time.Sleep(40 * time.Millisecond)
	m.checkQuiescence()
	if task := m.GetTask(conv); task == nil || task.quiescenceFired {
		t.Fatalf("in-flight work must keep the watcher from firing")
	}

	m.UnregisterRunningTool(conv, "exec-1")
	time.Sleep(40 * time.Millisecond)
	m.checkQuiescence()
	line := readTaskEvent(t, ch, time.Second)
	if !strings.Contains(line, `"quiescence"`) {
		t.Fatalf("expected a quiescence event once the tool drained, got %s", line)
	}
}

func TestQuiescenceDisabledByDefault(t *testing.T) {
	m := NewAgentTaskManager()
	conv := "conv-quiescence-off"
	startQuiescenceTestTask(t, m, conv)

	if task := m.GetTask(conv); task == nil || task.quiescence.Enabled() {
		t.Fatalf("the watchdog must be disabled when no window is configured")
	}
	time.Sleep(10 * time.Millisecond)
	m.checkQuiescence()
	if task := m.GetTask(conv); task == nil || task.quiescenceFired {
		t.Fatalf("a disabled watchdog must never fire")
	}
	if m.QuiescenceStalled(conv) {
		t.Fatalf("a disabled watchdog must never mark a run stalled")
	}
}

func TestNoteActivityToleratesMissingTask(t *testing.T) {
	m := NewAgentTaskManager()
	// No task registered: must not panic.
	m.NoteActivity("missing")
	m.NoteCompletedWork("missing")
	if m.QuiescenceStalled("missing") {
		t.Fatalf("unknown conversation must not report stalled")
	}
	var nilManager *AgentTaskManager
	nilManager.NoteActivity("x")
	nilManager.NoteCompletedWork("x")
	if nilManager.QuiescenceStalled("x") {
		t.Fatalf("nil manager must not report stalled")
	}
}
