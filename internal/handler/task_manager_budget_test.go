package handler

import (
	"testing"

	"kestrel/internal/runstate"
)

func TestMarkBudgetExceededFlagsRun(t *testing.T) {
	m := NewAgentTaskManager()
	defer m.Shutdown()

	conv := "conv-budget"
	if _, err := m.StartTask(conv, "test message", func(error) {}); err != nil {
		t.Fatalf("StartTask: %v", err)
	}

	if m.BudgetExceeded(conv) {
		t.Fatalf("a fresh run must not be flagged as budget exceeded")
	}
	if got := m.GetTaskSnapshot(conv); got == nil || got.Budget != "" {
		t.Fatalf("a fresh run's snapshot must not expose a budget reason, got %+v", got)
	}

	m.MarkBudgetExceeded(conv)

	if !m.BudgetExceeded(conv) {
		t.Fatalf("a marked run must be flagged so it is never reported clean")
	}
	if got := m.GetTaskSnapshot(conv); got == nil || got.Budget != string(runstate.CodeBudgetExhausted) {
		t.Fatalf("snapshot must expose the budget reason, got %+v", got)
	}

	// Marking is idempotent and the reason is stable.
	m.MarkBudgetExceeded(conv)
	if got := m.GetTaskSnapshot(conv); got == nil || got.Budget != string(runstate.CodeBudgetExhausted) {
		t.Fatalf("re-marking must not change the reason, got %+v", got)
	}
}

func TestBudgetExceededUnknownConversationIsNoop(t *testing.T) {
	m := NewAgentTaskManager()
	defer m.Shutdown()

	m.MarkBudgetExceeded("missing")
	if m.BudgetExceeded("missing") {
		t.Fatalf("an unknown conversation must not be flagged")
	}
	// Nil manager must be safe too.
	var nilM *AgentTaskManager
	nilM.MarkBudgetExceeded("missing")
	if nilM.BudgetExceeded("missing") {
		t.Fatalf("a nil manager must report false")
	}
}
