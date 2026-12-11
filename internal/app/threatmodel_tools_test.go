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

func TestThreatModelToolsUpsertGetList(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "threatmodel-tool.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	proj, err := db.CreateProject(&database.Project{Name: "Threat"})
	if err != nil {
		t.Fatal(err)
	}
	conv, err := db.CreateConversation("threat", database.ConversationCreateMeta{ProjectID: proj.ID})
	if err != nil {
		t.Fatal(err)
	}

	server := mcp.NewServer(zap.NewNop())
	registerThreatModelTools(server, db, zap.NewNop())
	ctx := mcp.WithMCPConversationID(context.Background(), conv.ID)

	result, _, err := server.CallTool(ctx, builtin.ToolUpsertThreatModel, map[string]interface{}{
		"target":           "https://App.Example.Test/login",
		"summary":          "Customer portal",
		"assets":           []interface{}{"api", "web"},
		"entry_points":     []interface{}{"/login", "/api"},
		"trust_boundaries": []interface{}{"internet -> dmz"},
		"threats": []interface{}{
			map[string]interface{}{"title": "Weak TLS", "likelihood": "high", "impact": "medium", "mitigations": []interface{}{"disable TLS 1.0"}},
		},
	})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("upsert result=%#v err=%v", result, err)
	}
	if text := toolResultText(result); !strings.Contains(text, "identity: app.example.test") {
		t.Fatalf("identity not normalized in the result: %s", text)
	}

	// A differently-named but same-host target resolves to the stored model.
	result, _, err = server.CallTool(ctx, builtin.ToolGetThreatModel, map[string]interface{}{
		"target": "http://app.example.test/",
	})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("get result=%#v err=%v", result, err)
	}
	text := toolResultText(result)
	for _, want := range []string{"Customer portal", "Weak TLS", "entry points: /login; /api"} {
		if !strings.Contains(text, want) {
			t.Fatalf("get result missing %q: %s", want, text)
		}
	}

	result, _, err = server.CallTool(ctx, builtin.ToolListThreatModels, map[string]interface{}{})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("list result=%#v err=%v", result, err)
	}
	if text := toolResultText(result); !strings.Contains(text, "app.example.test") {
		t.Fatalf("list did not include the model: %s", text)
	}
}

func TestThreatModelToolsNoProjectAndValidation(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "threatmodel-tool2.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	server := mcp.NewServer(zap.NewNop())
	registerThreatModelTools(server, db, zap.NewNop())

	// Unscoped call: there is no project to bind the model to.
	result, _, err := server.CallTool(context.Background(), builtin.ToolGetThreatModel, map[string]interface{}{"target": "app.example.test"})
	if err != nil || result == nil || !result.IsError {
		t.Fatalf("an unscoped get was accepted: result=%#v err=%v", result, err)
	}

	proj, _ := db.CreateProject(&database.Project{Name: "Threat"})
	conv, _ := db.CreateConversation("threat", database.ConversationCreateMeta{ProjectID: proj.ID})
	ctx := mcp.WithMCPConversationID(context.Background(), conv.ID)

	// A threat with an out-of-vocabulary rating is refused.
	result, _, err = server.CallTool(ctx, builtin.ToolUpsertThreatModel, map[string]interface{}{
		"target":  "app.example.test",
		"summary": "x",
		"threats": []interface{}{map[string]interface{}{"title": "t", "likelihood": "urgent"}},
	})
	if err != nil || result == nil || !result.IsError {
		t.Fatalf("an invalid threat was accepted: result=%#v err=%v", result, err)
	}

	// Missing target is a usage error.
	result, _, err = server.CallTool(ctx, builtin.ToolUpsertThreatModel, map[string]interface{}{"summary": "x"})
	if err != nil || result == nil || !result.IsError {
		t.Fatalf("a model without a target was accepted: result=%#v err=%v", result, err)
	}
}
