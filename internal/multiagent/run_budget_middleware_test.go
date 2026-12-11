package multiagent

import (
	"context"
	"errors"
	"testing"
	"time"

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

func TestBudgetClassForPhase(t *testing.T) {
	t.Parallel()
	cases := map[string]budget.Class{
		"eino_single":                    budget.ClassRoot,
		"deep_orchestrator":              budget.ClassRoot,
		"supervisor_orchestrator":        budget.ClassRoot,
		"plan_execute_planner_replanner": budget.ClassRoot,
		"plan_execute_executor":          budget.ClassDelegate,
		"sub_agent:recon":                budget.ClassDelegate,
		"  sub_agent:recon  ":            budget.ClassDelegate,
		"":                               budget.ClassRoot,
	}
	for phase, want := range cases {
		if got := budgetClassForPhase(phase); got != want {
			t.Fatalf("budgetClassForPhase(%q) = %v, want %v", phase, got, want)
		}
	}
}

// TestSubAgentMiddlewareStopsAtReserveBeforeRoot proves the reserve is wired
// through the phase: a sub-agent is stopped at the reserve-adjusted ceiling
// (0.3) while the root orchestrator may keep spending up to the full cap (0.5).
func TestSubAgentMiddlewareStopsAtReserveBeforeRoot(t *testing.T) {
	t.Parallel()
	g := budget.NewGuard(budget.Policy{LimitUSD: 0.5, ReserveFraction: 0.4, WarnFraction: 0.1})
	ctx := context.Background()

	sub := newAgenticRunBudgetMiddleware(nil, "sub_agent:recon", "test-model", g, testPricingTable())
	// 300 prompt tokens * 1000 USD/Mtok = 0.3 USD == the delegate ceiling.
	if _, _, err := sub.AfterModelRewriteState(ctx, agenticStateWithUsage(300), nil); !errors.Is(err, budget.ErrExceeded) {
		t.Fatalf("sub-agent should stop at the reserve ceiling, got %v", err)
	}

	// The root continues past the reserve line.
	root := newAgenticRunBudgetMiddleware(nil, "supervisor_orchestrator", "test-model", g, testPricingTable())
	if _, _, err := root.AfterModelRewriteState(ctx, agenticStateWithUsage(100), nil); err != nil {
		t.Fatalf("root must keep spending into the reserve, got %v", err)
	}
	// 0.3 + 0.1 + 0.2 = 0.6 USD crosses the full ceiling.
	if _, _, err := root.AfterModelRewriteState(ctx, agenticStateWithUsage(200), nil); !errors.Is(err, budget.ErrExceeded) {
		t.Fatalf("root should stop at the full ceiling, got %v", err)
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

func TestRunBudgetMiddlewarePausesThenResumesOnRaise(t *testing.T) {
	t.Parallel()
	g := budget.NewGuard(budget.Policy{LimitUSD: 0.2, WarnFraction: 0.5, Mode: budget.ModePause, PauseSeconds: 30})
	mw := newAgenticRunBudgetMiddleware(nil, "test", "test-model", g, testPricingTable())
	if mw == nil {
		t.Fatal("a configured pause-mode guard must produce a middleware")
	}

	// 200 prompt tokens * 1000 USD/Mtok = 0.2 USD == the ceiling: the root agent
	// must pause rather than stop.
	done := make(chan error, 1)
	go func() {
		_, _, err := mw.AfterModelRewriteState(context.Background(), agenticStateWithUsage(200), nil)
		done <- err
	}()

	// Wait until the run is parked at its ceiling.
	deadline := time.After(2 * time.Second)
	for !g.Blocked() {
		select {
		case err := <-done:
			t.Fatalf("middleware returned %v before parking at its ceiling", err)
		case <-deadline:
			t.Fatal("the run never parked at its ceiling")
		default:
			time.Sleep(2 * time.Millisecond)
		}
	}

	g.Raise(1) // buy room; the waiter must wake and let the run continue.
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("a resumed run returned %v, want nil", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the middleware did not resume after the ceiling was raised")
	}
}

func TestRunBudgetMiddlewarePauseWindowElapsesThenStops(t *testing.T) {
	t.Parallel()
	g := budget.NewGuard(budget.Policy{LimitUSD: 0.2, Mode: budget.ModePause, PauseSeconds: 1})
	mw := newAgenticRunBudgetMiddleware(nil, "test", "test-model", g, testPricingTable())
	_, _, err := mw.AfterModelRewriteState(context.Background(), agenticStateWithUsage(200), nil)
	if !errors.Is(err, budget.ErrExceeded) {
		t.Fatalf("an un-resumed pause should stop with ErrExceeded, got %v", err)
	}
}

func TestRunBudgetMiddlewarePauseCancelIsNotABudgetStop(t *testing.T) {
	t.Parallel()
	g := budget.NewGuard(budget.Policy{LimitUSD: 0.2, Mode: budget.ModePause, PauseSeconds: -1})
	mw := newAgenticRunBudgetMiddleware(nil, "test", "test-model", g, testPricingTable())
	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan error, 1)
	go func() {
		_, _, err := mw.AfterModelRewriteState(ctx, agenticStateWithUsage(200), nil)
		done <- err
	}()
	for !g.Blocked() {
		time.Sleep(2 * time.Millisecond)
	}
	cancel()

	select {
	case err := <-done:
		if errors.Is(err, budget.ErrExceeded) {
			t.Fatal("a cancellation must not be reported as a budget stop")
		}
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("got %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the paused run did not observe the cancellation")
	}
}
