package app

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"kestrel/internal/authctx"
	"kestrel/internal/database"
	"kestrel/internal/handler"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"

	"go.uber.org/zap"
)

func TestManageWebshellToolsRejectPrivateTargets(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "webshell-mcp-target.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	user, err := db.CreateRBACUser("webshell-operator", "WebShell Operator", "hash", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	principal := authctx.NewPrincipal(user.ID, user.Username, database.RBACScopeAll, map[string]bool{
		"webshell:read": true, "webshell:write": true, "webshell:delete": true,
	})
	ctx := authctx.WithPrincipal(context.Background(), principal)

	webshellHandler := handler.NewWebShellHandler(zap.NewNop(), db)
	server := mcp.NewServer(zap.NewNop())
	server.SetToolAuthorizer(mcpToolAuthorizer(db))
	registerWebshellManagementTools(server, db, webshellHandler, zap.NewNop())

	result, _, err := server.CallTool(ctx, builtin.ToolManageWebshellAdd, map[string]interface{}{
		"url": "http://169.254.169.254/latest/meta-data/",
	})
	if err != nil {
		t.Fatalf("add call failed unexpectedly: %v", err)
	}
	if result == nil || !result.IsError {
		t.Fatalf("private URL add result = %#v, want tool error", result)
	}
	connections, err := db.ListWebshellConnections()
	if err != nil {
		t.Fatal(err)
	}
	if len(connections) != 0 {
		t.Fatalf("private URL was persisted: %#v", connections)
	}

	existing := &database.WebShellConnection{
		ID:        "ws_existing",
		URL:       "http://8.8.8.8/shell.php",
		Type:      "php",
		Method:    "post",
		CmdParam:  "cmd",
		CreatedAt: time.Now(),
	}
	if err := db.CreateWebshellConnection(existing); err != nil {
		t.Fatal(err)
	}
	result, _, err = server.CallTool(ctx, builtin.ToolManageWebshellUpdate, map[string]interface{}{
		"connection_id": existing.ID,
		"url":           "http://127.0.0.1:8080/admin.php",
	})
	if err != nil {
		t.Fatalf("update call failed unexpectedly: %v", err)
	}
	if result == nil || !result.IsError {
		t.Fatalf("private URL update result = %#v, want tool error", result)
	}
	stored, err := db.GetWebshellConnection(existing.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored == nil || stored.URL != existing.URL {
		t.Fatalf("stored URL changed to %#v, want %q", stored, existing.URL)
	}
}
