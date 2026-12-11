package multiagent

import (
	"context"
	"errors"
	"strings"

	"kestrel/internal/budget"
	"kestrel/internal/config"
	"kestrel/internal/pricing"

	"github.com/cloudwego/eino/adk"
	"github.com/cloudwego/eino/schema"
	"go.uber.org/zap"
)

// The run budget middleware enforces a per-run spend ceiling at the one point
// where a model turn's real token usage is available: immediately after the
// model call. It prices that turn against the operator's rate table and, once
// the ceiling is reached, returns budget.ErrExceeded from AfterModelRewriteState
// — which Eino treats as fail-fast, aborting the run with that error rather than
// feeding the model another turn.
//
// All middleware instances of a single run share one *budget.Guard (built once
// in the run entry and threaded through einoChatModelTailConfig), so the spend
// of the supervisor, its sub-agents and the plan-execute executor all count
// against the same ceiling instead of each getting its own budget.

// newRunBudgetGuard builds the per-run spend guard and the pricing table it
// prices turns with. It returns (nil, table) when no ceiling is configured, so
// the caller can thread the pair into every tail config unconditionally.
func newRunBudgetGuard(appCfg *config.Config) (*budget.Guard, pricing.Table) {
	if appCfg == nil {
		return nil, pricing.Table{}
	}
	table := pricing.FromConfig(appCfg.Pricing)
	policy := appCfg.Pricing.RunBudgetPolicy()
	if !policy.Enabled() {
		return nil, table
	}
	return budget.NewGuard(policy), table
}

func newAgenticRunBudgetMiddleware(
	logger *zap.Logger,
	phase, modelName string,
	guard *budget.Guard,
	table pricing.Table,
) adk.TypedChatModelAgentMiddleware[*schema.AgenticMessage] {
	if guard == nil || !guard.Policy().Enabled() {
		return nil
	}
	return &agenticRunBudgetMiddleware{
		TypedBaseChatModelAgentMiddleware: &adk.TypedBaseChatModelAgentMiddleware[*schema.AgenticMessage]{},
		logger:                            logger,
		phase:                             phase,
		modelName:                         modelName,
		guard:                             guard,
		table:                             table,
	}
}

type agenticRunBudgetMiddleware struct {
	*adk.TypedBaseChatModelAgentMiddleware[*schema.AgenticMessage]
	logger    *zap.Logger
	phase     string
	modelName string
	guard     *budget.Guard
	table     pricing.Table
}

func (m *agenticRunBudgetMiddleware) AfterModelRewriteState(
	ctx context.Context,
	state *adk.TypedChatModelAgentState[*schema.AgenticMessage],
	_ *adk.TypedModelContext[*schema.AgenticMessage],
) (context.Context, *adk.TypedChatModelAgentState[*schema.AgenticMessage], error) {
	if m == nil || m.guard == nil || state == nil || len(state.Messages) == 0 {
		return ctx, state, nil
	}
	usage := lastAgenticRunUsage(state.Messages)
	if usage == nil {
		return ctx, state, nil
	}
	return ctx, state, m.observe(ctx, usage)
}

// newClassicRunBudgetMiddleware is the *schema.Message equivalent of
// newAgenticRunBudgetMiddleware, for the plan-execute planner/replanner path.
func newClassicRunBudgetMiddleware(
	logger *zap.Logger,
	phase, modelName string,
	guard *budget.Guard,
	table pricing.Table,
) adk.ChatModelAgentMiddleware {
	if guard == nil || !guard.Policy().Enabled() {
		return nil
	}
	return &classicRunBudgetMiddleware{
		BaseChatModelAgentMiddleware: &adk.BaseChatModelAgentMiddleware{},
		logger:                       logger,
		phase:                        phase,
		modelName:                    modelName,
		guard:                        guard,
		table:                        table,
	}
}

type classicRunBudgetMiddleware struct {
	*adk.BaseChatModelAgentMiddleware
	logger    *zap.Logger
	phase     string
	modelName string
	guard     *budget.Guard
	table     pricing.Table
}

func (m *classicRunBudgetMiddleware) AfterModelRewriteState(
	ctx context.Context,
	state *adk.ChatModelAgentState,
	_ *adk.ModelContext,
) (context.Context, *adk.ChatModelAgentState, error) {
	if m == nil || m.guard == nil || state == nil || len(state.Messages) == 0 {
		return ctx, state, nil
	}
	usage := lastClassicRunUsage(state.Messages)
	if usage == nil {
		return ctx, state, nil
	}
	return ctx, state, m.observe(ctx, usage)
}

// observe prices one turn's usage and reports what the run should do next.
func (m *agenticRunBudgetMiddleware) observe(ctx context.Context, usage *schema.TokenUsage) error {
	return observeRunBudget(ctx, m.logger, m.phase, m.modelName, m.guard, m.table, usage)
}

func (m *classicRunBudgetMiddleware) observe(ctx context.Context, usage *schema.TokenUsage) error {
	return observeRunBudget(ctx, m.logger, m.phase, m.modelName, m.guard, m.table, usage)
}

func observeRunBudget(
	ctx context.Context,
	logger *zap.Logger,
	phase, modelName string,
	guard *budget.Guard,
	table pricing.Table,
	usage *schema.TokenUsage,
) error {
	if guard == nil || usage == nil {
		return nil
	}
	class := budgetClassForPhase(phase)
	cost, priced := table.Cost(modelName, int64(usage.PromptTokens), int64(usage.CompletionTokens), int64(usage.PromptTokenDetails.CachedTokens))
	decision := guard.ObserveClass(cost, priced, class)
	switch decision {
	case budget.DecisionWarn:
		if logger != nil {
			logger.Warn("eino run spend approaching ceiling",
				zap.String("phase", phase),
				zap.String("model", modelName),
				zap.Float64("spent", guard.Spent()),
				zap.Float64("limit", guard.Policy().LimitUSD),
			)
		}
	case budget.DecisionPause:
		return awaitBudgetResume(ctx, logger, phase, modelName, guard, class)
	case budget.DecisionStop:
		if logger != nil {
			logger.Error("eino run stopped: spend ceiling reached",
				zap.String("phase", phase),
				zap.String("model", modelName),
				zap.Float64("spent", guard.Spent()),
				zap.Float64("limit", guard.Policy().LimitUSD),
				zap.Float64("stop_limit", guard.StopLimit(class)),
				zap.Int("unpriced_turns", guard.Unpriced()),
			)
		}
		return guard.ExceededErrorFor(class)
	}
	return nil
}

// awaitBudgetResume parks a pause-mode run at its ceiling until an operator
// raises the ceiling (see internal/runbudget), then lets it continue. It stops
// the run once the pause window elapses, and propagates a caller cancellation
// as-is rather than mislabeling it a budget stop.
func awaitBudgetResume(
	ctx context.Context,
	logger *zap.Logger,
	phase, modelName string,
	guard *budget.Guard,
	class budget.Class,
) error {
	if logger != nil {
		logger.Warn("eino run paused at spend ceiling; waiting for a budget raise",
			zap.String("phase", phase),
			zap.String("model", modelName),
			zap.Float64("spent", guard.Spent()),
			zap.Float64("limit", guard.Policy().LimitUSD),
		)
	}
	waitCtx, cancel := pauseWaitContext(ctx, guard.Policy())
	defer cancel()
	if err := guard.AwaitBudget(waitCtx); err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			if logger != nil {
				logger.Error("eino run stopped: budget pause window elapsed without a raise",
					zap.String("phase", phase),
					zap.Float64("spent", guard.Spent()),
					zap.Float64("limit", guard.Policy().LimitUSD),
				)
			}
			return guard.ExceededErrorFor(class)
		}
		return err
	}
	if logger != nil {
		logger.Info("eino run resumed after a budget raise",
			zap.String("phase", phase),
			zap.Float64("spent", guard.Spent()),
			zap.Float64("limit", guard.Policy().LimitUSD),
		)
	}
	return nil
}

// pauseWaitContext bounds how long a paused run waits for a raise. A negative
// pause window means wait until the run's own context ends.
func pauseWaitContext(ctx context.Context, p budget.Policy) (context.Context, context.CancelFunc) {
	if d, ok := p.PauseWindow(); ok {
		return context.WithTimeout(ctx, d)
	}
	return context.WithCancel(ctx)
}

// budgetClassForPhase maps a run phase to its spending class. Sub-agents and the
// plan-execute executor are delegates: they stop at the reserve-adjusted ceiling
// so the orchestrator/planner keeps enough budget to deliver a report. Every
// other phase (the single, deep or supervisor orchestrator, and the
// plan-execute planner/replanner) is a root spender with the full ceiling.
func budgetClassForPhase(phase string) budget.Class {
	p := strings.TrimSpace(phase)
	if strings.HasPrefix(p, "sub_agent:") || p == "plan_execute_executor" {
		return budget.ClassDelegate
	}
	return budget.ClassRoot
}

// lastAgenticRunUsage returns the usage of the most recent model response in the
// state, or nil when no priced turn is present.
func lastAgenticRunUsage(msgs []*schema.AgenticMessage) *schema.TokenUsage {
	for i := len(msgs) - 1; i >= 0; i-- {
		msg := msgs[i]
		if msg == nil || msg.ResponseMeta == nil {
			continue
		}
		if u := msg.ResponseMeta.TokenUsage; !tokenUsageEmpty(u) {
			return u
		}
	}
	return nil
}

// lastClassicRunUsage is lastAgenticRunUsage over the *schema.Message path.
func lastClassicRunUsage(msgs []adk.Message) *schema.TokenUsage {
	for i := len(msgs) - 1; i >= 0; i-- {
		msg := msgs[i]
		if msg == nil || msg.ResponseMeta == nil {
			continue
		}
		if u := msg.ResponseMeta.Usage; !tokenUsageEmpty(u) {
			return u
		}
	}
	return nil
}
