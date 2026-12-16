package app

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"kestrel/internal/database"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"

	"go.uber.org/zap"
)

func TestSearchToolTracesFindsEarlierOutput(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "traces.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	proj, err := db.CreateProject(&database.Project{Name: "Traces"})
	if err != nil {
		t.Fatal(err)
	}
	conv, err := db.CreateConversation("traces", database.ConversationCreateMeta{ProjectID: proj.ID})
	if err != nil {
		t.Fatal(err)
	}
	sibling, err := db.CreateConversation("traces sibling", database.ConversationCreateMeta{ProjectID: proj.ID})
	if err != nil {
		t.Fatal(err)
	}
	otherRaw, err := db.CreateConversation("traces other project", database.ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	_ = otherRaw

	saveObservation(t, db, conv.ID, "execute", map[string]interface{}{"command": "curl -i https://app.test/login"}, "HTTP/1.1 200 OK\nSet-Cookie: session=eyJhbGciOiJIUzI1NiJ9.deadbeef; HttpOnly\nX-Debug: /internal/export?tenant=all")
	saveObservation(t, db, sibling.ID, "http_request", map[string]interface{}{"url": "https://app.test/admin"}, "403 Forbidden\nX-Admin-Reason: missing-role-admin")
	saveObservation(t, db, otherRaw.ID, "http_request", map[string]interface{}{"url": "https://other.test/"}, "401 Unauthorized nothing shared")

	server := mcp.NewServer(zap.NewNop())
	registerTraceTools(server, db, zap.NewNop())
	ctx := mcp.WithMCPConversationID(context.Background(), conv.ID)

	result, _, err := server.CallTool(ctx, builtin.ToolSearchToolTraces, map[string]interface{}{
		"query": "eyJhbGciOiJIUzI1NiJ9",
	})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("search result=%#v err=%v", result, err)
	}
	text := toolResultText(result)
	if !strings.Contains(text, "execute") || !strings.Contains(text, "Set-Cookie") {
		t.Fatalf("search did not return snippet from own trace:\n%s", text)
	}
	if strings.Contains(text, "other.test") {
		t.Fatalf("search crossed conversation/project boundary:\n%s", text)
	}
	if strings.Contains(text, "missing-role-admin") {
		t.Fatalf("conversation scope leaked sibling trace:\n%s", text)
	}

	// project_wide reaches the sibling conversation in the same project.
	result, _, err = server.CallTool(ctx, builtin.ToolSearchToolTraces, map[string]interface{}{
		"query":        "missing-role-admin",
		"project_wide": true,
	})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("project-wide search result=%#v err=%v", result, err)
	}
	text = toolResultText(result)
	if !strings.Contains(text, sibling.ID) || !strings.Contains(text, "403 Forbidden") {
		t.Fatalf("project-wide search missed sibling trace:\n%s", text)
	}
	if strings.Contains(text, "other.test") {
		t.Fatalf("project-wide search crossed project boundary:\n%s", text)
	}

	// tool_name and status filters.
	result, _, err = server.CallTool(ctx, builtin.ToolSearchToolTraces, map[string]interface{}{
		"tool_name": "execute",
		"status":    "completed",
	})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("filtered search result=%#v err=%v", result, err)
	}
	if text := toolResultText(result); !strings.Contains(text, "execute") || strings.Contains(text, "http_request") {
		t.Fatalf("tool_name filter ignored:\n%s", text)
	}

	// No match is a clear, non-error answer.
	result, _, err = server.CallTool(ctx, builtin.ToolSearchToolTraces, map[string]interface{}{"query": "never-present-xyz"})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("empty search result=%#v err=%v", result, err)
	}
	if text := toolResultText(result); !strings.Contains(text, "No recorded tool trace matched") {
		t.Fatalf("unexpected empty result: %s", text)
	}
}

func TestSearchToolTracesRuntimeErrorMessages(t *testing.T) {
	// snippetWindow must not split a multi-byte rune at the edges.
	text := "prefix-ééé-secret-token-ééé-suffix"
	window := snippetWindow(text, strings.Index(text, "secret"), len("secret"), 6)
	if !strings.Contains(window, "secret-token") {
		t.Fatalf("window = %q", window)
	}
	for i, r := range window {
		if r == '\uFFFD' {
			t.Fatalf("window has replacement rune at %d: %q", i, window)
		}
	}
}
