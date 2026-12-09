package app

import (
	"context"
	"fmt"
	"strings"

	"kestrel/internal/agent"
	"kestrel/internal/database"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"

	"go.uber.org/zap"
)

// registerDecisionTools registers the structured decision-log tool. Agents call
// it to record an explainable step {hypothesis, action, why, result, tokens} as a
// durable audit artifact, instead of leaving reasoning only in the free-form
// process stream.
func registerDecisionTools(mcpServer *mcp.Server, db *database.DB, logger *zap.Logger) {
	if mcpServer == nil || db == nil {
		return
	}

	tool := mcp.Tool{
		Name: builtin.ToolRecordDecision,
		Description: "Record one structured decision for the audit trail: the hypothesis you are testing, the action you took, why you chose it, and the observed result. " +
			"Call it at meaningful decision points (choosing an attack path, concluding a check, pivoting after a negative result). " +
			"Keep each field a concise, factual sentence — this is an explainability artifact, not a narrative. " +
			"Requires the current conversation to be bound to a project.",
		ShortDescription: "Append a structured decision ({hypothesis, action, why, result}) to the project decision log",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"hypothesis": map[string]interface{}{
					"type":        "string",
					"description": "The hypothesis or open question being investigated.",
				},
				"action": map[string]interface{}{
					"type":        "string",
					"description": "The concrete action taken (tool, request, or check).",
				},
				"why": map[string]interface{}{
					"type":        "string",
					"description": "Why this action was chosen over the alternatives.",
				},
				"result": map[string]interface{}{
					"type":        "string",
					"description": "The observed outcome and what it implies for the next step.",
				},
				"tokens": map[string]interface{}{
					"type":        "integer",
					"description": "Optional token estimate consumed by this step (for cost accounting).",
					"minimum":     0,
				},
			},
			"required": []string{"hypothesis", "action"},
		},
	}

	mcpServer.RegisterTool(tool, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		convID := strings.TrimSpace(agent.ConversationIDFromContext(ctx))
		if convID == "" {
			return textResult("cannot resolve the current conversation; record_decision must be called within a conversation", true), nil
		}

		entry := &database.DecisionLogEntry{
			ConversationID: convID,
			Hypothesis:     stringFromArgs(args, "hypothesis"),
			Action:         stringFromArgs(args, "action"),
			Rationale:      stringFromArgs(args, "why"),
			Result:         stringFromArgs(args, "result"),
			Tokens:         intArg(args, "tokens", 0),
		}

		// Project binding is best-effort: a decision is still useful if the
		// conversation is not tied to a project, but we record it when known.
		if pid, err := projectIDFromConversation(db, ctx); err == nil {
			entry.ProjectID = pid
		}

		saved, err := db.RecordDecision(entry)
		if err != nil {
			return textResult(fmt.Sprintf("failed to record decision: %v", err), true), nil
		}
		if logger != nil {
			logger.Info("decision recorded",
				zap.String("conversation_id", saved.ConversationID),
				zap.String("project_id", saved.ProjectID),
				zap.Int("sequence", saved.Sequence))
		}
		return textResult(fmt.Sprintf("Recorded decision #%d (id=%s).", saved.Sequence, saved.ID), false), nil
	})
}

// stringFromArgs reads a trimmed string argument, tolerating non-string JSON types.
func stringFromArgs(args map[string]interface{}, key string) string {
	switch v := args[key].(type) {
	case string:
		return strings.TrimSpace(v)
	case nil:
		return ""
	default:
		return strings.TrimSpace(fmt.Sprint(v))
	}
}
