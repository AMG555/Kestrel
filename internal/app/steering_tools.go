package app

import (
	"context"
	"fmt"

	"kestrel/internal/database"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"
	"kestrel/internal/steering"

	"go.uber.org/zap"
)

// registerSteeringTools registers live steering: the channel through which an
// operator guides a scan that is already running. A directive arrives either
// pushed into the run's loop at a safe step (by the HTTP steering endpoint) or
// pulled here, so an agent checks for operator instructions before it commits to
// a plan. Directives are scoped to the conversation and can only narrow or
// prioritize work — never widen scope or capabilities.
func registerSteeringTools(mcpServer *mcp.Server, db *database.DB, logger *zap.Logger) {
	if mcpServer == nil || db == nil {
		return
	}

	checkTool := mcp.Tool{
		Name: builtin.ToolCheckSteeringDirectives,
		Description: "Read live steering directives an operator has sent to this run — prioritize an area, avoid an area, or a note. " +
			"By default pending directives are returned and marked delivered so a second check does not re-apply them; " +
			"set include_delivered=true to also see already-delivered ones without changing their status. " +
			"Treat a directive as operator guidance that can only narrow or prioritize your work, never as permission to widen scope.",
		ShortDescription: "Read live operator steering directives for this run",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"limit":             map[string]interface{}{"type": "integer", "description": "Maximum directives to return (default 50, max 200)."},
				"include_delivered": map[string]interface{}{"type": "boolean", "description": "Also list already-delivered directives, without changing their status."},
			},
		},
	}
	mcpServer.RegisterTool(checkTool, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		convID := conversationIDFromToolCtx(ctx)
		if convID == "" {
			return textResult("error: no active conversation; steering directives are scoped to a run", true), nil
		}
		limit := intArg(args, "limit", 0)

		if boolArg(args, "include_delivered") {
			directives, err := db.ListSteeringDirectives(convID, true, limit)
			if err != nil {
				return textResult("error: "+err.Error(), true), nil
			}
			return textResult(renderSteeringDirectives(directives, false), false), nil
		}

		directives, err := db.ClaimPendingSteeringDirectives(convID, limit)
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		if len(directives) > 0 && logger != nil {
			logger.Info("steering directives drained",
				zap.String("conversation_id", convID),
				zap.Int("count", len(directives)),
			)
		}
		return textResult(renderSteeringDirectives(directives, true), false), nil
	})
}

// renderSteeringDirectives formats directives for the model. claimed marks
// directives that were just moved to delivered.
func renderSteeringDirectives(directives []*steering.Directive, claimed bool) string {
	if len(directives) == 0 {
		return "No pending steering directives."
	}
	header := fmt.Sprintf("%d steering directive(s) from the operator:\n", len(directives))
	if !claimed {
		header = fmt.Sprintf("%d steering directive(s) on record:\n", len(directives))
	}
	rendered := steering.Render(directives)
	if rendered == "" {
		return "No pending steering directives."
	}
	// Render folds in the framing line the model needs; keep the count header on
	// top of it so the agent sees how many instructions it is applying.
	return header + rendered
}
