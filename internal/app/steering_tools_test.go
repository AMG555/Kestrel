package app

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"kestrel/internal/database"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"
	"kestrel/internal/steering"

	"go.uber.org/zap"
)

func newSteeringToolEnv(t *testing.T) (*mcp.Server, *database.DB, string) {
	t.Helper()
	db, err := database.NewDB(filepath.Join(t.TempDir(), "steering-tool.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	proj, err := db.CreateProject(&database.Project{Name: "Steering"})
	if err != nil {
		t.Fatal(err)
	}
	conv, err := db.CreateConversation("steering", database.ConversationCreateMeta{ProjectID: proj.ID})
	if err != nil {
		t.Fatal(err)
	}
	server := mcp.NewServer(zap.NewNop())
	registerSteeringTools(server, db, zap.NewNop())
	return server, db, conv.ID
}

func TestCheckSteeringDirectivesDrainsPending(t *testing.T) {
	server, db, convID := newSteeringToolEnv(t)
	ctx := mcp.WithMCPConversationID(context.Background(), convID)

	// Nothing queued yet.
	result, _, err := server.CallTool(ctx, builtin.ToolCheckSteeringDirectives, map[string]interface{}{})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("check result=%#v err=%v", result, err)
	}
	if text := toolResultText(result); !strings.Contains(text, "No pending steering") {
		t.Fatalf("unexpected empty output: %s", text)
	}

	if _, err := db.EnqueueSteeringDirective(&steering.Directive{
		ConversationID: convID, Kind: steering.KindFocus, Target: "auth flow", Actor: "alice",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.EnqueueSteeringDirective(&steering.Directive{
		ConversationID: convID, Kind: steering.KindExclude, Target: "/admin",
	}); err != nil {
		t.Fatal(err)
	}

	result, _, err = server.CallTool(ctx, builtin.ToolCheckSteeringDirectives, map[string]interface{}{})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("check result=%#v err=%v", result, err)
	}
	text := toolResultText(result)
	for _, want := range []string{"2 steering directive(s)", "prioritize: auth flow", "avoid: /admin", "can only narrow or prioritize"} {
		if !strings.Contains(text, want) {
			t.Fatalf("drain output missing %q: %s", want, text)
		}
	}

	// The drain claimed them: a second check sees nothing new.
	result, _, err = server.CallTool(ctx, builtin.ToolCheckSteeringDirectives, map[string]interface{}{})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("second check result=%#v err=%v", result, err)
	}
	if text := toolResultText(result); !strings.Contains(text, "No pending steering") {
		t.Fatalf("second check should be empty: %s", text)
	}

	// include_delivered lists the record without claiming.
	result, _, err = server.CallTool(ctx, builtin.ToolCheckSteeringDirectives, map[string]interface{}{"include_delivered": true})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("list result=%#v err=%v", result, err)
	}
	if text := toolResultText(result); !strings.Contains(text, "on record") || !strings.Contains(text, "prioritize: auth flow") {
		t.Fatalf("include_delivered output: %s", text)
	}
}

func TestCheckSteeringDirectivesRequiresConversation(t *testing.T) {
	server, _, _ := newSteeringToolEnv(t)
	result, _, err := server.CallTool(context.Background(), builtin.ToolCheckSteeringDirectives, map[string]interface{}{})
	if err != nil || result == nil || !result.IsError {
		t.Fatalf("unscoped check accepted: result=%#v err=%v", result, err)
	}
}
