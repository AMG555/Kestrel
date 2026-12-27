package database

import (
	"path/filepath"
	"testing"

	"go.uber.org/zap"
)

func TestModelTokenUsagePersistsFromUsageProcessDetail(t *testing.T) {
	db := newModelTokenUsageTestDB(t)
	conv, err := db.CreateConversation("usage", ConversationCreateMeta{})
	if err != nil {
		t.Fatalf("CreateConversation: %v", err)
	}
	msg, err := db.AddMessage(conv.ID, "assistant", "done", nil)
	if err != nil {
		t.Fatalf("AddMessage: %v", err)
	}
	if err := db.AddProcessDetail(msg.ID, conv.ID, modelTokenUsageEventType, "usage", map[string]interface{}{
		"source":           "eino",
		"orchestration":    "deep",
		"reason":           "final",
		"model":            "gpt-test",
		"modelCalls":       2,
		"promptTokens":     10,
		"completionTokens": 3,
		"totalTokens":      13,
		"cachedTokens":     4,
		"reasoningTokens":  1,
	}); err != nil {
		t.Fatalf("AddProcessDetail: %v", err)
	}

	stats, err := db.GetModelTokenUsageStats(ModelTokenUsageFilter{Access: RBACListAccess{Scope: RBACScopeAll}})
	if err != nil {
		t.Fatalf("GetModelTokenUsageStats: %v", err)
	}
	if stats.Summary.Events != 1 || stats.Summary.ModelCalls != 2 || stats.Summary.TotalTokens != 13 || stats.Summary.CachedTokens != 4 || stats.Summary.ReasoningTokens != 1 {
		t.Fatalf("summary = %#v", stats.Summary)
	}
	if len(stats.ByModel) != 1 || stats.ByModel[0].Key != "gpt-test" || stats.ByModel[0].TotalTokens != 13 {
		t.Fatalf("by model = %#v", stats.ByModel)
	}
}

func TestModelTokenUsageBackfillIsIdempotent(t *testing.T) {
	db := newModelTokenUsageTestDB(t)
	conv, err := db.CreateConversation("usage", ConversationCreateMeta{})
	if err != nil {
		t.Fatalf("CreateConversation: %v", err)
	}
	msg, err := db.AddMessage(conv.ID, "assistant", "done", nil)
	if err != nil {
		t.Fatalf("AddMessage: %v", err)
	}
	if err := db.AddProcessDetail(msg.ID, conv.ID, modelTokenUsageEventType, "usage", map[string]interface{}{
		"source": "eino", "modelCalls": 1, "promptTokens": 7, "completionTokens": 5, "totalTokens": 12,
	}); err != nil {
		t.Fatalf("AddProcessDetail: %v", err)
	}
	if err := db.BackfillModelTokenUsageFromProcessDetails(); err != nil {
		t.Fatalf("Backfill 1: %v", err)
	}
	if err := db.BackfillModelTokenUsageFromProcessDetails(); err != nil {
		t.Fatalf("Backfill 2: %v", err)
	}
	stats, err := db.GetModelTokenUsageStats(ModelTokenUsageFilter{Access: RBACListAccess{Scope: RBACScopeAll}})
	if err != nil {
		t.Fatalf("GetModelTokenUsageStats: %v", err)
	}
	if stats.Summary.Events != 1 || stats.Summary.TotalTokens != 12 {
		t.Fatalf("summary after backfill = %#v", stats.Summary)
	}
}

// TestModelTokenUsageByModelTotals verifies the cost input query groups by model
// across conversations and is not clipped by the display limit applied to the
// ByModel breakdown.
func TestModelTokenUsageByModelTotals(t *testing.T) {
	db := newModelTokenUsageTestDB(t)
	add := func(convTitle, model string, prompt, completion, cached int64) {
		t.Helper()
		conv, err := db.CreateConversation(convTitle, ConversationCreateMeta{})
		if err != nil {
			t.Fatalf("CreateConversation: %v", err)
		}
		msg, err := db.AddMessage(conv.ID, "assistant", "done", nil)
		if err != nil {
			t.Fatalf("AddMessage: %v", err)
		}
		if err := db.AddProcessDetail(msg.ID, conv.ID, modelTokenUsageEventType, "usage", map[string]interface{}{
			"source":           "eino",
			"model":            model,
			"modelCalls":       1,
			"promptTokens":     prompt,
			"completionTokens": completion,
			"cachedTokens":     cached,
		}); err != nil {
			t.Fatalf("AddProcessDetail: %v", err)
		}
	}
	add("run-1", "gpt-x", 100, 10, 20)
	add("run-2", "gpt-x", 200, 30, 40)
	add("run-3", "gpt-y", 50, 5, 0)

	totals, err := db.ModelTokenUsageByModelTotals(ModelTokenUsageFilter{Access: RBACListAccess{Scope: RBACScopeAll}})
	if err != nil {
		t.Fatalf("ModelTokenUsageByModelTotals: %v", err)
	}
	byModel := map[string]ModelTokenUsageBreakdown{}
	for _, row := range totals {
		byModel[row.Key] = row
	}
	x, ok := byModel["gpt-x"]
	if !ok {
		t.Fatalf("gpt-x missing from totals: %#v", totals)
	}
	if x.PromptTokens != 300 || x.CompletionTokens != 40 || x.CachedTokens != 60 {
		t.Fatalf("gpt-x totals = %#v, want prompt=300 completion=40 cached=60", x)
	}
	if _, ok := byModel["gpt-y"]; !ok {
		t.Fatalf("gpt-y missing from totals: %#v", totals)
	}
}

func newModelTokenUsageTestDB(t *testing.T) *DB {
	t.Helper()
	db, err := NewDB(filepath.Join(t.TempDir(), "usage.db"), zap.NewNop())
	if err != nil {
		t.Fatalf("NewDB: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}
