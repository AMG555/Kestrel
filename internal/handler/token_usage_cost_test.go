package handler

import (
	"math"
	"path/filepath"
	"testing"

	"go.uber.org/zap"
	"kestrel/internal/config"
	"kestrel/internal/database"
	"kestrel/internal/pricing"
)

// TestEstimateCostRollsUpPricedAndUnpriced verifies the conversation handler
// prices recorded usage across models, sums the total, and reports an unpriced
// model instead of guessing at it.
func TestEstimateCostRollsUpPricedAndUnpriced(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "cost.db"), zap.NewNop())
	if err != nil {
		t.Fatalf("NewDB: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	conv, err := db.CreateConversation("cost run", database.ConversationCreateMeta{})
	if err != nil {
		t.Fatalf("CreateConversation: %v", err)
	}
	addUsage := func(model string, prompt, completion int64) {
		t.Helper()
		msg, err := db.AddMessage(conv.ID, "assistant", "done", nil)
		if err != nil {
			t.Fatalf("AddMessage: %v", err)
		}
		// Event type the database recognises for usage rollups.
		if err := db.AddProcessDetail(msg.ID, conv.ID, "eino_usage_summary", "usage", map[string]interface{}{
			"source":           "eino",
			"model":            model,
			"modelCalls":       1,
			"promptTokens":     prompt,
			"completionTokens": completion,
		}); err != nil {
			t.Fatalf("AddProcessDetail: %v", err)
		}
	}
	addUsage("gpt-4o", 1_000_000, 0)
	addUsage("gpt-4o-mini", 2_000_000, 0)
	addUsage("mystery-model", 1_000_000, 0)

	h := NewConversationHandler(db, zap.NewNop())
	h.SetPricingTable(pricing.FromConfig(config.PricingConfig{
		Rates: []config.ModelRate{
			{ModelPattern: "gpt-4o-mini", InputPerMTok: 0.15, OutputPerMTok: 0.60},
			{ModelPattern: "gpt-4o", InputPerMTok: 2.50, OutputPerMTok: 10.0},
		},
	}))

	filter := database.ModelTokenUsageFilter{
		ConversationID: conv.ID,
		Access:         database.RBACListAccess{Scope: database.RBACScopeAll},
	}
	est := h.estimateCost(filter)
	if est == nil {
		t.Fatal("expected a cost estimate")
	}
	// gpt-4o 1M @ $2.50 = 2.50; gpt-4o-mini 2M @ $0.15 = 0.30
	if math.Abs(est.Total-2.80) > 1e-9 {
		t.Fatalf("total = %v, want 2.80", est.Total)
	}
	if len(est.UnpricedModels) != 1 || est.UnpricedModels[0] != "mystery-model" {
		t.Fatalf("unpriced = %v, want [mystery-model]", est.UnpricedModels)
	}
	if est.PricedModels != 2 {
		t.Fatalf("priced models = %d, want 2", est.PricedModels)
	}
}

// TestEstimateCostDisabledIsNil: a disabled table adds no cost block, so the API
// response is unchanged for deployments that do not use pricing.
func TestEstimateCostDisabledIsNil(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "cost.db"), zap.NewNop())
	if err != nil {
		t.Fatalf("NewDB: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	h := NewConversationHandler(db, zap.NewNop())
	if est := h.estimateCost(database.ModelTokenUsageFilter{}); est != nil {
		t.Fatalf("zero-value pricing should yield no estimate, got %#v", est)
	}
	off := false
	h.SetPricingTable(pricing.FromConfig(config.PricingConfig{Enabled: &off}))
	if est := h.estimateCost(database.ModelTokenUsageFilter{}); est != nil {
		t.Fatalf("disabled pricing should yield no estimate, got %#v", est)
	}
}
