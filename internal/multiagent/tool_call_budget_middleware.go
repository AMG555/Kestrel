package multiagent

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"

	"kestrel/internal/config"

	"github.com/cloudwego/eino/compose"
	"github.com/cloudwego/eino/schema"
	"go.uber.org/zap"
)

// Tool-call budget middleware enforces agent.max_tool_calls at the tool
// boundary, independently of the model's cooperation and of the iteration cap.
// It is off by default (max_tool_calls <= 0). Assessment tools consume budget;
// bookkeeping tools that record or read findings, facts and status do not, so
// exhausting the budget can never stop the agent from preserving a finding it
// already confirmed before writing its final summary.

func appendToolCallBudgetMiddleware(mws []compose.ToolMiddleware, appCfg *config.Config, logger *zap.Logger, phase string) []compose.ToolMiddleware {
	if appCfg == nil || appCfg.Agent.MaxToolCalls <= 0 {
		return mws
	}
	return append(mws, newToolCallBudgetMiddleware(appCfg.Agent.MaxToolCalls, logger, phase))
}

func newToolCallBudgetMiddleware(limit int, logger *zap.Logger, phase string) compose.ToolMiddleware {
	var used atomic.Int64
	allow := func(name string) bool {
		if isToolCallBudgetExempt(name) {
			return true
		}
		n := used.Add(1)
		if int(n) <= limit {
			return true
		}
		if int(n) == limit+1 && logger != nil {
			logger.Warn("tool-call budget exhausted; refusing further assessment tools",
				zap.String("phase", phase),
				zap.Int("limit", limit),
				zap.String("tool", name),
			)
		}
		return false
	}
	refusal := func(name string) string {
		return fmt.Sprintf(
			"[Tool Budget] The per-run tool-call budget of %d calls is exhausted; %q was not executed. "+
				"Stop calling assessment tools now. Record any already-confirmed findings with record_vulnerability (still allowed), "+
				"then finish with a concise summary of what you confirmed and what you could not test.",
			limit, name,
		)
	}
	return compose.ToolMiddleware{
		Invokable: func(next compose.InvokableToolEndpoint) compose.InvokableToolEndpoint {
			return func(ctx context.Context, input *compose.ToolInput) (*compose.ToolOutput, error) {
				name := ""
				if input != nil {
					name = input.Name
				}
				if !allow(name) {
					return &compose.ToolOutput{Result: refusal(name)}, nil
				}
				return next(ctx, input)
			}
		},
		Streamable: func(next compose.StreamableToolEndpoint) compose.StreamableToolEndpoint {
			return func(ctx context.Context, input *compose.ToolInput) (*compose.StreamToolOutput, error) {
				name := ""
				if input != nil {
					name = input.Name
				}
				if !allow(name) {
					return &compose.StreamToolOutput{Result: schema.StreamReaderFromArray([]string{refusal(name)})}, nil
				}
				return next(ctx, input)
			}
		},
	}
}

func isToolCallBudgetExempt(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "record_vulnerability",
		"list_vulnerabilities",
		"get_vulnerability",
		"bind_finding_evidence",
		"get_finding_evidence",
		"dedupe_findings",
		"confirm_finding",
		"upsert_project_fact",
		"get_project_fact",
		"list_project_facts",
		"search_project_facts",
		"record_decision",
		"record_agent_status",
		"view_agent_graph",
		"exit",
		"transfer_to_agent":
		return true
	default:
		return false
	}
}
