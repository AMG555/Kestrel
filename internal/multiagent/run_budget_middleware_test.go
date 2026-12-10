package multiagent

import (
	"context"
	"errors"
	"testing"

	"kestrel/internal/budget"
	"kestrel/internal/config"
	"kestrel/internal/pricing"

	"github.com/cloudwego/eino/adk"
	"github.com/cloudwego/eino/schema"
)

func testPricingTable() pricing.Table {
	return pricing.FromConfig(config.PricingConfig{
		Enabled: boolPtr(true),
		Rates: []config.ModelRate{{
			ModelPattern:  "test-model",
			InputPerMTok:  1000, // 1 USD per 1k prompt tokens, easy arithmetic
			OutputPerMTok: 1000,
		}},
	})
}

func boolPtr(v bool) *bool { return &v }

func agenticStateWithUsage(promptTokens int) *adk.TypedChatModelAgentState[*schema.AgenticMessage] {
	return &adk.TypedChatModelAgentState[*schema.AgenticMessage]{
		Messages: []*schema.AgenticMessage{{
			Role:         schema.AgenticRoleTypeAssistant,
			ResponseMeta: &schema.AgenticResponseMeta{TokenUsage: &schema.TokenUsage{PromptTokens: promptTokens, TotalTokens: promptTokens}},
		}},
	}
}

func TestRunBudgetMiddlewareStopsAtCeiling(t *testing.T) {
	t.Parallel()
	g := budget.NewGuard(budget.Policy{LimitUSD: 0.5, WarnFraction: 0.5})
	mw := newAgenticRunBudgetMiddleware(nil, "test", "test-model", g, testPricingTable())
	if mw == nil {
		t.Fatal("a configured guard must produce a middleware")
	}

	// 200 prompt tokens * 1000 USD/Mtok = 0.2 USD: under 0.5 but over the warn line.
	state := agenticStateWithUsage(200)
	if _, _, err := mw.AfterModelRewriteState(context.Background(), state, nil); err != nil {
		t.Fatalf("first turn should not stop the run: %v", err)
	}
	// Another 0.3 USD crosses the ceiling (total 0.5).
	_, _, err := mw.AfterModelRewriteState(context.Background(), agenticStateWithUsage(300), nil)
	if !errors.Is(err, budget.ErrExceeded) {
		t.Fatalf("second turn should return ErrExceeded, got %v", err)
	}
}

func TestRunBudgetMiddlewareInertWithoutCeilingOrRate(t *testing.T) {
	t.Parallel()
	// No ceiling: no middleware at all.
	if mw := newAgenticRunBudgetMiddleware(nil, "test", "test-model", nil, testPricingTable()); mw != nil {
		t.Fatal("nil guard must yield no middleware")
	}
	if mw := newAgenticRunBudgetMiddleware(nil, "test", "test-model", budget.NewGuard(budget.Policy{}), testPricingTable()); mw != nil {
		t.Fatal("disabled policy must yield no middleware")
	}

	// A ceiling on an unpriced model: the middleware exists but never stops,
	// because an unpriced turn is never treated as free.
	g := budget.NewGuard(budget.Policy{LimitUSD: 0.0001})
	mw := newAgenticRunBudgetMiddleware(nil, "test", "unpriced-model", g, testPricingTable())
	if mw == nil {
		t.Fatal("expected a middleware for an enabled ceiling")
	}
	for i := 0; i < 3; i++ {
		if _, _, err := mw.AfterModelRewriteState(context.Background(), agenticStateWithUsage(1_000_000), nil); err != nil {
			t.Fatalf("unpriced model must not stop the run: %v", err)
		}
	}
	if g.Unpriced() != 3 {
		t.Fatalf("unpriced turns = %d, want 3", g.Unpriced())
	}
}

func TestClassicRunBudgetMiddlewareStopsAtCeiling(t *testing.T) {
	t.Parallel()
	g := budget.NewGuard(budget.Policy{LimitUSD: 0.1})
	mw := newClassicRunBudgetMiddleware(nil, "test", "test-model", g, testPricingTable())
	if mw == nil {
		t.Fatal("expected a middleware for an enabled ceiling")
	}
	state := &adk.ChatModelAgentState{
		Messages: []adk.Message{{
			Role:         schema.Assistant,
			ResponseMeta: &schema.ResponseMeta{Usage: &schema.TokenUsage{PromptTokens: 200}},
		}},
	}
	if _, _, err := mw.AfterModelRewriteState(context.Background(), state, nil); !errors.Is(err, budget.ErrExceeded) {
		t.Fatalf("classic path should stop at the ceiling, got %v", err)
	}
}

func TestLastRunUsagePicksMostRecent(t *testing.T) {
	t.Parallel()
	msgs := []*schema.AgenticMessage{
		{ResponseMeta: &schema.AgenticResponseMeta{TokenUsage: &schema.TokenUsage{PromptTokens: 5}}},
		{Role: schema.AgenticRoleTypeAssistant},
		{ResponseMeta: &schema.AgenticResponseMeta{TokenUsage: &schema.TokenUsage{PromptTokens: 9}}},
	}
	if u := lastAgenticRunUsage(msgs); u == nil || u.PromptTokens != 9 {
		t.Fatalf("expected the most recent usage (9), got %+v", u)
	}
	if u := lastAgenticRunUsage(nil); u != nil {
		t.Fatalf("nil messages should yield nil usage, got %+v", u)
	}
}
