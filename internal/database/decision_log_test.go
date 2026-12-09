package database

import (
	"path/filepath"
	"testing"

	"go.uber.org/zap"
)

func newDecisionTestDB(t *testing.T) *DB {
	t.Helper()
	db, err := NewDB(filepath.Join(t.TempDir(), "decisions.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestRecordDecision_SequenceAndScope(t *testing.T) {
	db := newDecisionTestDB(t)

	first, err := db.RecordDecision(&DecisionLogEntry{
		ConversationID: "conv-1",
		ProjectID:      "proj-1",
		Hypothesis:     "Login endpoint may be vulnerable to SQLi",
		Action:         "Send a quote-balancing payload to /api/login",
		Rationale:      "Error-based SQLi is cheap to test first",
		Result:         "500 with SQL syntax error → likely injectable",
	})
	if err != nil {
		t.Fatalf("record first: %v", err)
	}
	if first.Sequence != 1 {
		t.Fatalf("first sequence = %d, want 1", first.Sequence)
	}
	if first.ID == "" {
		t.Fatalf("expected an id")
	}

	second, err := db.RecordDecision(&DecisionLogEntry{
		ConversationID: "conv-1",
		ProjectID:      "proj-1",
		Action:         "Confirm with a UNION payload",
	})
	if err != nil {
		t.Fatalf("record second: %v", err)
	}
	if second.Sequence != 2 {
		t.Fatalf("second sequence = %d, want 2", second.Sequence)
	}

	// A different conversation gets its own sequence space.
	other, err := db.RecordDecision(&DecisionLogEntry{ConversationID: "conv-2", Action: "Recon"})
	if err != nil {
		t.Fatalf("record other: %v", err)
	}
	if other.Sequence != 1 {
		t.Fatalf("other conversation sequence = %d, want 1", other.Sequence)
	}
}

func TestRecordDecision_RequiresMeaning(t *testing.T) {
	db := newDecisionTestDB(t)
	if _, err := db.RecordDecision(&DecisionLogEntry{}); err == nil {
		t.Fatalf("expected an error for an empty decision")
	}
	if _, err := db.RecordDecision(nil); err == nil {
		t.Fatalf("expected an error for a nil decision")
	}
}

func TestRecordDecision_SanitizesAndBounds(t *testing.T) {
	db := newDecisionTestDB(t)
	long := make([]byte, 0, 5000)
	for i := 0; i < 5000; i++ {
		long = append(long, 'a')
	}
	saved, err := db.RecordDecision(&DecisionLogEntry{
		Action: "multi\nline\taction",
		Result: string(long),
	})
	if err != nil {
		t.Fatalf("record: %v", err)
	}
	if got := saved.Action; got != "multi line action" {
		t.Fatalf("action not sanitized: %q", got)
	}
	if len([]rune(saved.Result)) > maxDecisionFieldRunes+1 {
		t.Fatalf("result not bounded: %d runes", len([]rune(saved.Result)))
	}
}

func TestListDecisions_FilterAndCount(t *testing.T) {
	db := newDecisionTestDB(t)
	for i := 0; i < 3; i++ {
		if _, err := db.RecordDecision(&DecisionLogEntry{ProjectID: "proj-1", Action: "a"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.RecordDecision(&DecisionLogEntry{ProjectID: "proj-2", Action: "b"}); err != nil {
		t.Fatal(err)
	}

	got, err := db.ListDecisions(DecisionLogFilter{ProjectID: "proj-1"}, 10, 0)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("list proj-1 = %d, want 3", len(got))
	}

	count, err := db.CountDecisions(DecisionLogFilter{ProjectID: "proj-2"})
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if count != 1 {
		t.Fatalf("count proj-2 = %d, want 1", count)
	}
}
