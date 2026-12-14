package app

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kestrel/internal/authctx"
	"kestrel/internal/config"
	"kestrel/internal/database"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"

	"go.uber.org/zap"
)

func TestStageWorkspaceFileToolStagesIntoSessionWorkspace(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "stage-tool.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	conv, err := db.CreateConversation("stage", database.ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}

	workspace := filepath.Join(t.TempDir(), "workspace")
	cfg := &config.Config{}
	cfg.Agent.WorkspaceRootDir = workspace

	srcDir := t.TempDir()
	src := filepath.Join(srcDir, "rockyou.txt")
	if err := os.WriteFile(src, []byte("password\n123456\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	server := mcp.NewServer(zap.NewNop())
	registerStageTools(server, db, cfg, zap.NewNop())

	ctx := mcp.WithMCPConversationID(context.Background(), conv.ID)
	result, _, err := server.CallTool(ctx, builtin.ToolStageWorkspaceFile, map[string]interface{}{"source": src})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("stage result=%#v err=%v", result, err)
	}
	text := toolResultText(result)
	if !strings.Contains(text, "staged") || !strings.Contains(text, "rockyou.txt") {
		t.Fatalf("stage message = %s", text)
	}

	dest := filepath.Join(workspace, "conversations", conv.ID, "rockyou.txt")
	got, err := os.ReadFile(dest)
	if err != nil {
		t.Fatalf("read staged file: %v", err)
	}
	if string(got) != "password\n123456\n" {
		t.Fatalf("staged content = %q", got)
	}
	manifest, err := os.ReadFile(filepath.Join(workspace, "conversations", conv.ID, ".kestrel", "staged.jsonl"))
	if err != nil || !strings.Contains(string(manifest), "rockyou.txt") {
		t.Fatalf("staging manifest missing: %q err=%v", string(manifest), err)
	}

	// A second stage onto the same destination is refused without force.
	again, _, err := server.CallTool(ctx, builtin.ToolStageWorkspaceFile, map[string]interface{}{"source": src})
	if err != nil || again == nil || !again.IsError {
		t.Fatalf("a duplicate stage without force was accepted: result=%#v err=%v", again, err)
	}
}

func TestStageWorkspaceFileToolRejectsBadSource(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "stage-bad.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	conv, err := db.CreateConversation("stage", database.ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.Agent.WorkspaceRootDir = t.TempDir()
	server := mcp.NewServer(zap.NewNop())
	registerStageTools(server, db, cfg, zap.NewNop())

	ctx := mcp.WithMCPConversationID(context.Background(), conv.ID)
	result, _, err := server.CallTool(ctx, builtin.ToolStageWorkspaceFile, map[string]interface{}{"source": filepath.Join(t.TempDir(), "missing.bin")})
	if err != nil || result == nil || !result.IsError {
		t.Fatalf("a missing source was accepted: result=%#v err=%v", result, err)
	}
}

// TestNewReachToolsHaveAuthorizationPolicies proves each newly added builtin
// tool has an explicit policy (never the "no policy registered" fall-through)
// and denies a caller that lacks the required permission.
func TestNewReachToolsHaveAuthorizationPolicies(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "reach-authz.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	authorize := mcpToolAuthorizer(db)

	newTools := []string{
		builtin.ToolListPlaybooks,
		builtin.ToolGetPlaybook,
		builtin.ToolInstallPlaybook,
		builtin.ToolStageWorkspaceFile,
	}

	// No permissions: every tool must be denied, and never via the
	// missing-policy fall-through.
	none := authctx.WithPrincipal(context.Background(), authctx.NewPrincipal("u", "u", database.RBACScopeAll, map[string]bool{}))
	for _, name := range newTools {
		err := authorize(none, name, nil)
		if err == nil {
			t.Errorf("%s was allowed without any permission", name)
		}
		if err != nil && strings.Contains(err.Error(), "no authorization policy registered") {
			t.Errorf("%s has no explicit authorization policy", name)
		}
	}

	// Granting the required permission must clear the policy check itself (the
	// stage tool may still fail on conversation scope, which is a different
	// error).
	granted := authctx.WithPrincipal(context.Background(), authctx.NewPrincipal("u", "u", database.RBACScopeAll, map[string]bool{
		"workflow:read":       true,
		"workflow:write":      true,
		"agent:local-execute": true,
	}))
	for _, name := range newTools {
		err := authorize(granted, name, nil)
		if err != nil && strings.Contains(err.Error(), "no authorization policy registered") {
			t.Errorf("%s fell through to the missing-policy branch", name)
		}
		if err != nil && strings.Contains(err.Error(), "missing permission") {
			t.Errorf("%s denied a caller holding its permission: %v", name, err)
		}
	}
}
