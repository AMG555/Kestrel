package handler

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"kestrel/internal/agentfinalizer"
	"kestrel/internal/budget"
	"kestrel/internal/multiagent"
	"kestrel/internal/runstate"

	"go.uber.org/zap"
)

func (h *AgentHandler) finalizeAgentRunForDelivery(
	conversationID string,
	assistantMessageID string,
	agentMode string,
	result *multiagent.RunResult,
	mcpExecutionIDs []string,
	reasoningContent string,
) agentfinalizer.Decision {
	return h.finalizeAgentRunForDeliveryWithPolicy(conversationID, assistantMessageID, agentMode, result, mcpExecutionIDs, reasoningContent, false)
}

func (h *AgentHandler) finalizeAgentRunForDeliveryWithPolicy(
	conversationID string,
	assistantMessageID string,
	agentMode string,
	result *multiagent.RunResult,
	mcpExecutionIDs []string,
	reasoningContent string,
	requireExecutionEvidence bool,
) agentfinalizer.Decision {
	decision := agentfinalizer.FromRunResult(h.db, result, agentfinalizer.Input{
		ConversationID:           conversationID,
		AssistantMessageID:       assistantMessageID,
		AgentMode:                agentMode,
		MCPExecutionIDs:          mcpExecutionIDs,
		RequireExecutionEvidence: requireExecutionEvidence,
		Stalled:                  h.runStalledByQuiescence(conversationID),
		BudgetExhausted:          h.runBudgetExceeded(conversationID),
	})
	h.persistFinalizationDecision(conversationID, assistantMessageID, agentMode, mcpExecutionIDs, reasoningContent, decision)
	return decision
}

// runStalledByQuiescence reports whether the quiescence watchdog stopped the run
// for this conversation, so the finalizer can mark it stalled rather than clean.
func (h *AgentHandler) runStalledByQuiescence(conversationID string) bool {
	return h != nil && h.tasks != nil && h.tasks.QuiescenceStalled(conversationID)
}

// quiescenceStopNotice is the bounded, client-safe sentence shown when a run was
// stopped by the quiescence watchdog.
const quiescenceStopNotice = "The run went silent without completing its planned work, so it was stopped and reported as stalled (not clean)."

// handleQuiescenceStop records and reports a run that the quiescence watchdog
// stopped. It preserves any partial reply, appends a durable notice, emits a
// quiescence event, and returns the terminal task status ("stalled").
func (h *AgentHandler) handleQuiescenceStop(conversationID, assistantMessageID string, result *multiagent.RunResult, sendEvent func(string, string, interface{})) string {
	if result != nil && assistantMessageID != "" {
		if err := h.mergeAssistantMessagePartialOnCancel(assistantMessageID, result.Response); err != nil && h.logger != nil {
			h.logger.Warn("failed to merge partial reply before quiescence stop", zap.Error(err), zap.String("conversationId", conversationID))
		}
	}
	if assistantMessageID != "" {
		if err := h.appendAssistantMessageNotice(assistantMessageID, quiescenceStopNotice); err != nil && h.logger != nil {
			h.logger.Warn("failed to update assistant message after quiescence stop", zap.Error(err), zap.String("conversationId", conversationID))
		}
		if h.db != nil {
			_ = h.db.AddProcessDetail(assistantMessageID, conversationID, "quiescence", quiescenceStopNotice, nil)
		}
	}
	if sendEvent != nil {
		sendEvent("quiescence", quiescenceStopNotice, map[string]interface{}{
			"conversationId": conversationID,
			"messageId":      assistantMessageID,
			"reason":         string(runstate.CodeRunStalled),
			"stalled":        true,
		})
	}
	return agentfinalizer.StatusStalled
}

// runBudgetExceeded reports whether the run for conversationID was stopped by
// its per-run spend ceiling, so the finalizer marks it budget_exhausted.
func (h *AgentHandler) runBudgetExceeded(conversationID string) bool {
	return h != nil && h.tasks != nil && h.tasks.BudgetExceeded(conversationID)
}

// isBudgetExceededStop reports whether a run error is the per-run spend-ceiling
// stop, so callers can report it distinctly from a generic execution failure.
func isBudgetExceededStop(runErr error) bool {
	return runErr != nil && errors.Is(runErr, budget.ErrExceeded)
}

// budgetStopNotice is the bounded, client-safe sentence shown when a run was
// stopped because it reached its configured per-run spend ceiling.
const budgetStopNotice = "The run reached its configured spend ceiling and was stopped before completing its planned work, so it is reported as incomplete (not clean)."

// handleBudgetStop records and reports a run the spend ceiling stopped. It
// preserves any partial reply, appends a durable notice, emits a
// budget_exhausted event, and returns the terminal task status.
func (h *AgentHandler) handleBudgetStop(conversationID, assistantMessageID string, result *multiagent.RunResult, sendEvent func(string, string, interface{})) string {
	if h.tasks != nil {
		h.tasks.MarkBudgetExceeded(conversationID)
	}
	if result != nil && assistantMessageID != "" {
		if err := h.mergeAssistantMessagePartialOnCancel(assistantMessageID, result.Response); err != nil && h.logger != nil {
			h.logger.Warn("failed to merge partial reply before budget stop", zap.Error(err), zap.String("conversationId", conversationID))
		}
	}
	if assistantMessageID != "" {
		if err := h.appendAssistantMessageNotice(assistantMessageID, budgetStopNotice); err != nil && h.logger != nil {
			h.logger.Warn("failed to update assistant message after budget stop", zap.Error(err), zap.String("conversationId", conversationID))
		}
		if h.db != nil {
			_ = h.db.AddProcessDetail(assistantMessageID, conversationID, "budget", budgetStopNotice, nil)
		}
	}
	if sendEvent != nil {
		sendEvent("budget_exhausted", budgetStopNotice, map[string]interface{}{
			"conversationId": conversationID,
			"messageId":      assistantMessageID,
			"reason":         string(runstate.CodeBudgetExhausted),
		})
	}
	return agentfinalizer.StatusBudgetExhausted
}

func (h *AgentHandler) decideAgentRunForDeliveryWithPolicy(
	conversationID string,
	assistantMessageID string,
	agentMode string,
	result *multiagent.RunResult,
	mcpExecutionIDs []string,
	requireExecutionEvidence bool,
) agentfinalizer.Decision {
	return agentfinalizer.FromRunResult(h.db, result, agentfinalizer.Input{
		ConversationID:           conversationID,
		AssistantMessageID:       assistantMessageID,
		AgentMode:                agentMode,
		MCPExecutionIDs:          mcpExecutionIDs,
		RequireExecutionEvidence: requireExecutionEvidence,
		Stalled:                  h.runStalledByQuiescence(conversationID),
		BudgetExhausted:          h.runBudgetExceeded(conversationID),
	})
}

func (h *AgentHandler) decideAgentRunForDelivery(
	conversationID string,
	assistantMessageID string,
	agentMode string,
	result *multiagent.RunResult,
	mcpExecutionIDs []string,
) agentfinalizer.Decision {
	return agentfinalizer.FromRunResult(h.db, result, agentfinalizer.Input{
		ConversationID:           conversationID,
		AssistantMessageID:       assistantMessageID,
		AgentMode:                agentMode,
		MCPExecutionIDs:          mcpExecutionIDs,
		RequireExecutionEvidence: false,
	})
}

func (h *AgentHandler) persistFinalizationDecision(
	conversationID string,
	assistantMessageID string,
	agentMode string,
	mcpExecutionIDs []string,
	reasoningContent string,
	decision agentfinalizer.Decision,
) {
	if assistantMessageID == "" || h.db == nil {
		return
	}
	_ = h.db.AddProcessDetail(assistantMessageID, conversationID, "finalization_check", finalizationCheckMessage(decision), decision)
	if decision.Finalizable {
		if err := h.db.UpdateAssistantMessageFinalize(assistantMessageID, decision.FinalText, mcpExecutionIDs, reasoningContent); err != nil && h.logger != nil {
			h.logger.Warn("failed to update final assistant message", zap.Error(err), zap.String("conversationId", conversationID), zap.String("agentMode", agentMode))
		}
		return
	}
	_, _ = h.db.Exec("UPDATE messages SET content = ?, updated_at = ? WHERE id = ?", finalizationBlockedMessage(decision), time.Now(), assistantMessageID)
}

func (h *AgentHandler) finalizeCandidateForDelivery(
	conversationID string,
	assistantMessageID string,
	agentMode string,
	response string,
	mcpExecutionIDs []string,
	awaitingHITL bool,
	reasoningContent string,
) agentfinalizer.Decision {
	return h.finalizeCandidateForDeliveryWithPolicy(conversationID, assistantMessageID, agentMode, response, mcpExecutionIDs, awaitingHITL, reasoningContent, false)
}

func (h *AgentHandler) finalizeCandidateForDeliveryWithPolicy(
	conversationID string,
	assistantMessageID string,
	agentMode string,
	response string,
	mcpExecutionIDs []string,
	awaitingHITL bool,
	reasoningContent string,
	requireExecutionEvidence bool,
) agentfinalizer.Decision {
	decision := agentfinalizer.Decide(h.db, agentfinalizer.Input{
		Response:                 response,
		ConversationID:           conversationID,
		AssistantMessageID:       assistantMessageID,
		AgentMode:                agentMode,
		MCPExecutionIDs:          mcpExecutionIDs,
		AwaitingHITL:             awaitingHITL,
		RequireExecutionEvidence: requireExecutionEvidence,
		Stalled:                  h.runStalledByQuiescence(conversationID),
		BudgetExhausted:          h.runBudgetExceeded(conversationID),
	})
	if assistantMessageID == "" || h.db == nil {
		return decision
	}
	_ = h.db.AddProcessDetail(assistantMessageID, conversationID, "finalization_check", finalizationCheckMessage(decision), decision)
	if decision.Finalizable {
		if err := h.db.UpdateAssistantMessageFinalize(assistantMessageID, decision.FinalText, mcpExecutionIDs, reasoningContent); err != nil && h.logger != nil {
			h.logger.Warn("failed to update final assistant message", zap.Error(err), zap.String("conversationId", conversationID), zap.String("agentMode", agentMode))
		}
		return decision
	}
	_, _ = h.db.Exec("UPDATE messages SET content = ?, updated_at = ? WHERE id = ?", finalizationBlockedMessage(decision), time.Now(), assistantMessageID)
	return decision
}

func finalizationCheckMessage(d agentfinalizer.Decision) string {
	if d.Finalizable {
		return "Final reply check passed."
	}
	return finalizationBlockedMessage(d)
}

func finalizationBlockedMessage(d agentfinalizer.Decision) string {
	if d.CompletionReason == "workflow_rejected" && strings.TrimSpace(d.FinalText) != "" {
		return d.FinalText
	}
	parts := []string{"Task has not yet met the Final reply conditions, not generating a successful conclusion."}
	if d.CompletionReason != "" {
		parts = append(parts, "Reason: "+d.CompletionReason)
	}
	if len(d.PendingExecutionIDs) > 0 {
		parts = append(parts, fmt.Sprintf("still %d tool execution(s) not yet finished: %s", len(d.PendingExecutionIDs), strings.Join(d.PendingExecutionIDs, ", ")))
	}
	if len(d.MissingChecks) > 0 {
		parts = append(parts, "missing checks: "+strings.Join(d.MissingChecks, "; "))
	}
	return strings.Join(parts, "\n")
}

func finalizationResponsePayload(d agentfinalizer.Decision, extra map[string]interface{}) map[string]interface{} {
	return agentfinalizer.ResponsePayload(d, extra)
}

func requestRequiresExecutionEvidence(req *ChatRequest) bool {
	return req != nil && req.Finalization.RequireExecutionEvidence != nil && *req.Finalization.RequireExecutionEvidence
}
