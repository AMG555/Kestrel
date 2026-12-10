package multiagent

import (
	"context"
	"strings"

	"github.com/cloudwego/eino/adk"
	"github.com/cloudwego/eino/schema"
	"go.uber.org/zap"
)

type einoModelInputTelemetryMiddleware struct {
	adk.BaseChatModelAgentMiddleware
	logger         *zap.Logger
	modelName      string
	conversationID string
	phase          string
}

func newEinoModelInputTelemetryMiddleware(
	logger *zap.Logger,
	modelName string,
	conversationID string,
	phase string,
) adk.ChatModelAgentMiddleware {
	if logger == nil {
		return nil
	}
	return &einoModelInputTelemetryMiddleware{
		logger:         logger,
		modelName:      strings.TrimSpace(modelName),
		conversationID: strings.TrimSpace(conversationID),
		phase:          strings.TrimSpace(phase),
	}
}

func (m *einoModelInputTelemetryMiddleware) BeforeModelRewriteState(
	ctx context.Context,
	state *adk.ChatModelAgentState,
	mc *adk.ModelContext,
) (context.Context, *adk.ChatModelAgentState, error) {
	if m == nil || m.logger == nil || state == nil {
		return ctx, state, nil
	}
	tools := mcTools(mc)
	comp := EstimateInputComposition(m.modelName, state.Messages, tools)
	m.logger.Info("eino model input estimated",
		zap.String("phase", m.phase),
		zap.String("conversation_id", m.conversationID),
		zap.Int("messages", len(state.Messages)),
		zap.Int("tools", len(tools)),
		zap.Int("input_tokens_estimated", comp.TotalTokens),
		zap.Int("input_bytes", comp.TotalBytes),
		zap.Int("system_static_tokens", comp.SystemStaticTokens),
		zap.Int("system_dynamic_tokens", comp.SystemDynamicTokens),
		zap.Int("tools_tokens", comp.ToolsTokens),
		zap.Int("tool_result_tokens", comp.ToolResultTokens),
		zap.Int("tool_result_bytes", comp.ToolResultBytes),
		zap.Any("messages_tokens_by_role", comp.MessagesTokensByRole),
	)
	return ctx, state, nil
}

func mcTools(mc *adk.ModelContext) []*schema.ToolInfo {
	if mc == nil || len(mc.Tools) == 0 {
		return nil
	}
	return mc.Tools
}

func logPlanExecuteModelInputEstimate(
	logger *zap.Logger,
	modelName string,
	conversationID string,
	phase string,
	msgs []adk.Message,
) {
	if logger == nil {
		return
	}
	comp := EstimateInputComposition(modelName, msgs, nil)
	logger.Info("eino model input estimated",
		zap.String("phase", phase),
		zap.String("conversation_id", strings.TrimSpace(conversationID)),
		zap.Int("messages", len(msgs)),
		zap.Int("tools", 0),
		zap.Int("input_tokens_estimated", comp.TotalTokens),
		zap.Int("input_bytes", comp.TotalBytes),
		zap.Int("system_static_tokens", comp.SystemStaticTokens),
		zap.Int("system_dynamic_tokens", comp.SystemDynamicTokens),
		zap.Int("tool_result_tokens", comp.ToolResultTokens),
		zap.Any("messages_tokens_by_role", comp.MessagesTokensByRole),
	)
}
