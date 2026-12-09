package app

import (
	"context"
	"fmt"
	"strings"
	"time"

	"kestrel/internal/agent"
	"kestrel/internal/database"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"

	"go.uber.org/zap"
)

// registerTestObjectTools registers the test-object registry. An engagement
// that creates state on a target (an account, an uploaded file, a cloud
// resource, a listener) calls register_test_object so the report can state
// exactly what was created and whether it is known to be gone. This is the
// audit counterpart to the task-scoped cleanup registry: the registry performs
// the best-effort undo, this records it for the reader.
func registerTestObjectTools(mcpServer *mcp.Server, db *database.DB, logger *zap.Logger) {
	if mcpServer == nil || db == nil {
		return
	}

	mcpServer.RegisterTool(mcp.Tool{
		Name: builtin.ToolRegisterTestObject,
		Description: "Record a stateful object you created on the target so it is tracked and reported: an account, an uploaded file, a cloud resource, a listener, a database row, a DNS record or secret. " +
			"Call it immediately after creating the object, with a concrete identifier (the username, path, URL, ARN, ...) and, when you know it, how to remove it. " +
			"When you later remove it, call update_test_object_status with status=cleaned so the report does not flag it as left behind.",
		ShortDescription: "Track a stateful object created on the target for audit and teardown",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"kind": map[string]interface{}{
					"type":        "string",
					"description": "Object class.",
					"enum":        database.TestObjectKinds,
				},
				"identifier": map[string]interface{}{
					"type":        "string",
					"description": "Concrete handle: username, path, URL, ARN, bucket/key, listener address.",
				},
				"description": map[string]interface{}{
					"type":        "string",
					"description": "Short human description of what was created and why.",
				},
				"cleanup_hint": map[string]interface{}{
					"type":        "string",
					"description": "How to remove it (command, API call, console path).",
				},
			},
			"required": []string{"kind", "identifier"},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		convID := strings.TrimSpace(agent.ConversationIDFromContext(ctx))
		if convID == "" {
			return textResult("cannot resolve the current conversation; register_test_object must be called within a conversation", true), nil
		}
		obj := &database.TestObject{
			ConversationID: convID,
			Kind:           stringFromArgs(args, "kind"),
			Identifier:     stringFromArgs(args, "identifier"),
			Description:    stringFromArgs(args, "description"),
			CleanupHint:    stringFromArgs(args, "cleanup_hint"),
		}
		if pid, err := projectIDFromConversation(db, ctx); err == nil {
			obj.ProjectID = pid
		}
		saved, err := db.RecordTestObject(obj)
		if err != nil {
			return textResult(fmt.Sprintf("failed to register test object: %v", err), true), nil
		}
		if logger != nil {
			logger.Info("test object registered",
				zap.String("conversation_id", saved.ConversationID),
				zap.String("project_id", saved.ProjectID),
				zap.String("kind", saved.Kind),
				zap.String("id", saved.ID))
		}
		return textResult(fmt.Sprintf("Registered test object %s (kind=%s, id=%s). Mark it cleaned when you remove it.", saved.Identifier, saved.Kind, saved.ID), false), nil
	})

	mcpServer.RegisterTool(mcp.Tool{
		Name: builtin.ToolUpdateTestObjectStatus,
		Description: "Update the lifecycle status of a tracked test object: cleaned (removed and confirmed gone), failed (teardown did not succeed), abandoned (intentionally left in place, documented), or active. " +
			"Call it with status=cleaned as soon as you have removed an object you registered.",
		ShortDescription: "Mark a tracked test object cleaned/failed/abandoned",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"id": map[string]interface{}{
					"type":        "string",
					"description": "Registry id returned by register_test_object.",
				},
				"status": map[string]interface{}{
					"type":        "string",
					"description": "New lifecycle status.",
					"enum":        []string{"active", "cleaned", "failed", "abandoned"},
				},
			},
			"required": []string{"id", "status"},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		id := stringFromArgs(args, "id")
		if id == "" {
			return textResult("id is required", true), nil
		}
		status := database.NormalizeTestObjectStatus(stringFromArgs(args, "status"))
		updated, err := db.SetTestObjectStatus(id, status, time.Now().UTC())
		if err != nil {
			return textResult(fmt.Sprintf("failed to update test object: %v", err), true), nil
		}
		return textResult(fmt.Sprintf("Test object %s is now %s.", updated.Identifier, updated.Status), false), nil
	})

	mcpServer.RegisterTool(mcp.Tool{
		Name:             builtin.ToolListTestObjects,
		Description:      "List the stateful objects tracked for the current conversation (optionally filtered by status). Use it to check what still needs to be cleaned up before finishing.",
		ShortDescription: "List tracked test objects for this conversation",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"status": map[string]interface{}{
					"type":        "string",
					"description": "Optional filter.",
					"enum":        []string{"active", "cleaned", "failed", "abandoned"},
				},
			},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		convID := strings.TrimSpace(agent.ConversationIDFromContext(ctx))
		filter := database.TestObjectFilter{ConversationID: convID}
		if s := stringFromArgs(args, "status"); s != "" {
			filter.Status = database.NormalizeTestObjectStatus(s)
		}
		objs, err := db.ListTestObjects(filter, 500, 0)
		if err != nil {
			return textResult(fmt.Sprintf("failed to list test objects: %v", err), true), nil
		}
		if len(objs) == 0 {
			return textResult("No tracked test objects.", false), nil
		}
		var sb strings.Builder
		fmt.Fprintf(&sb, "%d tracked test object(s):\n", len(objs))
		for _, o := range objs {
			fmt.Fprintf(&sb, "- [%s] %s %s — %s", o.Status, o.Kind, o.Identifier, o.Description)
			if o.CleanupHint != "" {
				fmt.Fprintf(&sb, " (cleanup: %s)", o.CleanupHint)
			}
			sb.WriteString("\n")
		}
		return textResult(strings.TrimSpace(sb.String()), false), nil
	})
}
