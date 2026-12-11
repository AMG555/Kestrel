package app

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"kestrel/internal/agentgraph"
	"kestrel/internal/database"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"

	"go.uber.org/zap"
)

func newAgentGraphToolEnv(t *testing.T) (*mcp.Server, *database.DB, string) {
	t.Helper()
	db, err := database.NewDB(filepath.Join(t.TempDir(), "agentgraph-tool.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	proj, err := db.CreateProject(&database.Project{Name: "Graph"})
	if err != nil {
		t.Fatal(err)
	}
	conv, err := db.CreateConversation("graph", database.ConversationCreateMeta{ProjectID: proj.ID})
	if err != nil {
		t.Fatal(err)
	}
	server := mcp.NewServer(zap.NewNop())
	registerAgentGraphTools(server, db, zap.NewNop())
	return server, db, conv.ID
}

func TestAgentGraphToolsViewAndRecord(t *testing.T) {
	server, db, convID := newAgentGraphToolEnv(t)
	ctx := mcp.WithMCPConversationID(context.Background(), convID)

	// No snapshot yet.
	result, _, err := server.CallTool(ctx, builtin.ToolViewAgentGraph, map[string]interface{}{})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("view result=%#v err=%v", result, err)
	}
	if text := toolResultText(result); !strings.Contains(text, "No agent graph") {
		t.Fatalf("unexpected empty view: %s", text)
	}

	// Seed a snapshot the way a run does.
	if _, err := db.SaveAgentGraph(&agentgraph.Snapshot{
		ConversationID: convID,
		RootID:         "coordinator",
		Orchestration:  "supervisor",
		Agents: []agentgraph.Agent{
			{ID: "coordinator", Status: agentgraph.StatusRunning},
			{ID: "recon", ParentID: "coordinator", Status: agentgraph.StatusWaiting, Role: "recon"},
		},
	}); err != nil {
		t.Fatal(err)
	}

	result, _, err = server.CallTool(ctx, builtin.ToolViewAgentGraph, map[string]interface{}{})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("view result=%#v err=%v", result, err)
	}
	text := toolResultText(result)
	for _, want := range []string{"coordinator [running]", "recon [waiting]", "resumable yes"} {
		if !strings.Contains(text, want) {
			t.Fatalf("view missing %q: %s", want, text)
		}
	}

	result, _, err = server.CallTool(ctx, builtin.ToolRecordAgentStatus, map[string]interface{}{
		"agent_id": "recon",
		"status":   "completed",
		"summary":  "found /admin",
	})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("record result=%#v err=%v", result, err)
	}
	if text := toolResultText(result); !strings.Contains(text, "recon is now completed") {
		t.Fatalf("unexpected record output: %s", text)
	}

	// The update is persisted.
	stored, err := db.GetAgentGraph(convID)
	if err != nil || stored == nil {
		t.Fatalf("stored = %+v err=%v", stored, err)
	}
	if a := stored.Find("recon"); a == nil || a.Status != agentgraph.StatusCompleted || a.Summary != "found /admin" {
		t.Fatalf("status not persisted: %+v", a)
	}
}

func TestAgentGraphToolsErrors(t *testing.T) {
	server, _, convID := newAgentGraphToolEnv(t)
	ctx := mcp.WithMCPConversationID(context.Background(), convID)

	// No conversation context.
	result, _, err := server.CallTool(context.Background(), builtin.ToolViewAgentGraph, map[string]interface{}{})
	if err != nil || result == nil || !result.IsError {
		t.Fatalf("unscoped view accepted: result=%#v err=%v", result, err)
	}

	// Missing agent id.
	result, _, err = server.CallTool(ctx, builtin.ToolRecordAgentStatus, map[string]interface{}{"status": "running"})
	if err != nil || result == nil || !result.IsError {
		t.Fatalf("missing agent id accepted: result=%#v err=%v", result, err)
	}

	// Recording against a run with no snapshot is a no-op message, not an error.
	result, _, err = server.CallTool(ctx, builtin.ToolRecordAgentStatus, map[string]interface{}{"agent_id": "x", "status": "running"})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("record with no graph: result=%#v err=%v", result, err)
	}
	if text := toolResultText(result); !strings.Contains(text, "No agent graph") {
		t.Fatalf("unexpected output: %s", text)
	}
}
