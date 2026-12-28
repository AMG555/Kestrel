package app

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"kestrel/internal/authctx"
	"kestrel/internal/database"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"
	"kestrel/internal/playbook"

	"go.uber.org/zap"
)

func newPlaybookTestServer(t *testing.T, db *database.DB) *mcp.Server {
	t.Helper()
	server := mcp.NewServer(zap.NewNop())
	registerPlaybookTools(server, db, zap.NewNop())
	return server
}

func TestListPlaybooksToolListsEveryPreset(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "list-playbooks.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	server := newPlaybookTestServer(t, db)
	result, _, err := server.CallTool(context.Background(), builtin.ToolListPlaybooks, map[string]interface{}{})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("list_playbooks result=%#v err=%v", result, err)
	}
	text := toolResultText(result)
	for _, name := range playbook.Names() {
		if !strings.Contains(text, name) {
			t.Fatalf("list_playbooks omitted %q:\n%s", name, text)
		}
	}
}

func TestGetPlaybookToolReturnsStepsAndGraph(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "get-playbook.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	server := newPlaybookTestServer(t, db)
	result, _, err := server.CallTool(context.Background(), builtin.ToolGetPlaybook, map[string]interface{}{"name": "web-assessment"})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("get_playbook result=%#v err=%v", result, err)
	}
	text := toolResultText(result)
	for _, want := range []string{"web-assessment", "Steps:", "Recon", "Probe", "Verify", "Graph JSON:", "playbook-web-assessment"} {
		if !strings.Contains(text, want) {
			t.Fatalf("get_playbook output missing %q:\n%s", want, text)
		}
	}

	unknown, _, err := server.CallTool(context.Background(), builtin.ToolGetPlaybook, map[string]interface{}{"name": "nope"})
	if err != nil || unknown == nil || !unknown.IsError {
		t.Fatalf("an unknown playbook was not an error: result=%#v err=%v", unknown, err)
	}
}

func TestInstallPlaybookToolSeedsAndIsIdempotent(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "install-playbook.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	server := newPlaybookTestServer(t, db)
	first, _, err := server.CallTool(context.Background(), builtin.ToolInstallPlaybook, map[string]interface{}{"name": "regression-retest"})
	if err != nil || first == nil || first.IsError {
		t.Fatalf("install_playbook result=%#v err=%v", first, err)
	}
	if !strings.Contains(toolResultText(first), "Installed playbook regression-retest") {
		t.Fatalf("first install message: %s", toolResultText(first))
	}
	wf, err := db.GetWorkflowDefinition(playbook.ID("regression-retest"))
	if err != nil || wf == nil {
		t.Fatalf("workflow not seeded: %+v err=%v", wf, err)
	}
	if !wf.Enabled {
		t.Fatalf("seeded workflow is not enabled: %+v", wf)
	}

	second, _, err := server.CallTool(context.Background(), builtin.ToolInstallPlaybook, map[string]interface{}{"name": "regression-retest"})
	if err != nil || second == nil || second.IsError {
		t.Fatalf("re-install result=%#v err=%v", second, err)
	}
	if !strings.Contains(toolResultText(second), "unchanged") {
		t.Fatalf("re-install was not idempotent: %s", toolResultText(second))
	}

	missing, _, err := server.CallTool(context.Background(), builtin.ToolInstallPlaybook, map[string]interface{}{})
	if err != nil || missing == nil || !missing.IsError {
		t.Fatalf("an install without a name was accepted: result=%#v err=%v", missing, err)
	}
}

func TestInstallPlaybookToolRequiresGlobalWorkflowScope(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "install-playbook-rbac.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	authorize := mcpToolAuthorizer(db)

	assigned := authctx.NewPrincipalWithScopes("u1", "u1", database.RBACScopeAssigned,
		map[string]bool{"workflow:write": true},
		map[string]string{"workflow:write": database.RBACScopeAssigned})
	if err := authorize(authctx.WithPrincipal(context.Background(), assigned), builtin.ToolInstallPlaybook, map[string]interface{}{"name": "quick-recon"}); err == nil || !strings.Contains(err.Error(), "all scope") {
		t.Fatalf("assigned-scope install_playbook error = %v, want all-scope denial", err)
	}

	global := authctx.NewPrincipalWithScopes("admin", "admin", database.RBACScopeAll,
		map[string]bool{"workflow:write": true},
		map[string]string{"workflow:write": database.RBACScopeAll})
	if err := authorize(authctx.WithPrincipal(context.Background(), global), builtin.ToolInstallPlaybook, map[string]interface{}{"name": "quick-recon"}); err != nil {
		t.Fatalf("all-scope install_playbook denied: %v", err)
	}

	readOnly := authctx.NewPrincipalWithScopes("reader", "reader", database.RBACScopeAll,
		map[string]bool{"workflow:read": true},
		map[string]string{"workflow:read": database.RBACScopeAll})
	if err := authorize(authctx.WithPrincipal(context.Background(), readOnly), builtin.ToolInstallPlaybook, map[string]interface{}{"name": "quick-recon"}); err == nil || !strings.Contains(err.Error(), "missing permission workflow:write") {
		t.Fatalf("read-only install_playbook error = %v, want missing permission denial", err)
	}
}

// TestEveryPresetRendersAtLeastOneStep proves the step renderer never produces
// an empty overview for a shipped preset.
func TestEveryPresetRendersAtLeastOneStep(t *testing.T) {
	for _, p := range playbook.All() {
		if len(playbookSteps(p.Graph)) == 0 {
			t.Fatalf("preset %q rendered no steps", p.Name)
		}
	}
}
