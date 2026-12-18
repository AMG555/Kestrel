package app

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"kestrel/internal/authctx"
	"kestrel/internal/config"
	"kestrel/internal/database"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"
	"kestrel/internal/testcoverage"

	"go.uber.org/zap"
)

func newTestCoverageEnv(t *testing.T, enabled bool) (*mcp.Server, context.Context, *database.DB, *database.Project, *database.Conversation) {
	t.Helper()
	db, err := database.NewDB(filepath.Join(t.TempDir(), "testcoverage.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	proj, err := db.CreateProject(&database.Project{Name: "Coverage"})
	if err != nil {
		t.Fatal(err)
	}
	conv, err := db.CreateConversation("coverage", database.ConversationCreateMeta{ProjectID: proj.ID})
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.TestCoverage.Enabled = enabled
	server := mcp.NewServer(zap.NewNop())
	registerTestCoverageTools(server, db, cfg, zap.NewNop())
	ctx := mcp.WithMCPConversationID(context.Background(), conv.ID)
	return server, ctx, db, proj, conv
}

func TestTestCoverageToolsDisabledByDefault(t *testing.T) {
	server, _, _, _, _ := newTestCoverageEnv(t, false)
	if server.ToolExists(builtin.ToolRecordTestCoverage) || server.ToolExists(builtin.ToolListTestCoverage) {
		t.Fatal("test coverage tools must not register when test_coverage.enabled is false")
	}
	// nil config also stays off
	server2 := mcp.NewServer(zap.NewNop())
	registerTestCoverageTools(server2, nil, nil, zap.NewNop())
	if server2.ToolExists(builtin.ToolRecordTestCoverage) {
		t.Fatal("test coverage tool registered with nil db/config")
	}
}

func TestTestCoverageToolsRecordListAndReconcileLink(t *testing.T) {
	server, ctx, db, proj, _ := newTestCoverageEnv(t, true)
	if !server.ToolExists(builtin.ToolRecordTestCoverage) || !server.ToolExists(builtin.ToolListTestCoverage) {
		t.Fatal("test coverage tools not registered when enabled")
	}

	result, _, err := server.CallTool(ctx, builtin.ToolRecordTestCoverage, map[string]interface{}{
		"surface":   "POST /api/login",
		"risk_area": "sqli",
		"outcome":   "tested",
		"note":      "tried ' OR 1=1; login rejected",
	})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("record clean result=%#v err=%v", result, err)
	}
	if text := toolResultText(result); !strings.Contains(text, "provenance: agent_reported") || !strings.Contains(text, "risk_area: injection") {
		t.Fatalf("unexpected record output: %s", text)
	}
	entries, err := db.ListTestCoverageEntries(proj.ID, testcoverage.Filter{})
	if err != nil || len(entries) != 1 {
		t.Fatalf("entries = %v err=%v", entries, err)
	}
	firstID := entries[0].ID
	if entries[0].Outcome != "tested_clean" || entries[0].Provenance != "agent_reported" {
		t.Fatalf("entry = %+v", entries[0])
	}

	// finding_recorded requires a linked finding that exists in the project.
	failed, _, err := server.CallTool(ctx, builtin.ToolRecordTestCoverage, map[string]interface{}{
		"surface":   "POST /api/login",
		"risk_area": "injection",
		"outcome":   "finding_recorded",
	})
	if err != nil || failed == nil || !failed.IsError {
		t.Fatalf("finding_recorded without vulnerability_id accepted: %#v err=%v", failed, err)
	}
	failed, _, _ = server.CallTool(ctx, builtin.ToolRecordTestCoverage, map[string]interface{}{
		"surface":          "POST /api/login",
		"risk_area":        "injection",
		"outcome":          "finding_recorded",
		"vulnerability_id": "does-not-exist",
	})
	if failed == nil || !failed.IsError {
		t.Fatalf("unknown vulnerability_id accepted: %#v", failed)
	}

	vuln, err := db.CreateVulnerability(&database.Vulnerability{ProjectID: proj.ID, Title: "Login SQLi", Severity: "high", Status: "confirmed"})
	if err != nil {
		t.Fatal(err)
	}
	// A finding in another project cannot be linked across the boundary.
	otherProj, _ := db.CreateProject(&database.Project{Name: "Other"})
	otherVuln, _ := db.CreateVulnerability(&database.Vulnerability{ProjectID: otherProj.ID, Title: "Other", Severity: "high", Status: "confirmed"})
	cross, _, _ := server.CallTool(ctx, builtin.ToolRecordTestCoverage, map[string]interface{}{
		"surface":          "POST /api/login",
		"risk_area":        "injection",
		"outcome":          "finding_recorded",
		"vulnerability_id": otherVuln.ID,
	})
	if cross == nil || !cross.IsError || !strings.Contains(toolResultText(cross), "different project") {
		t.Fatalf("cross-project finding link not rejected: %#v", cross)
	}

	result, _, err = server.CallTool(ctx, builtin.ToolRecordTestCoverage, map[string]interface{}{
		"surface":          "POST /api/login",
		"risk_area":        "injection",
		"outcome":          "finding_recorded",
		"vulnerability_id": vuln.ID,
		"note":             "error-based SQLi confirmed",
	})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("record linked finding result=%#v err=%v", result, err)
	}
	entries, err = db.ListTestCoverageEntries(proj.ID, testcoverage.Filter{})
	if err != nil || len(entries) != 1 {
		t.Fatalf("re-record should update the same (surface,risk_area) pair: %v err=%v", entries, err)
	}
	if entries[0].ID != firstID || entries[0].Outcome != "finding_recorded" || entries[0].VulnerabilityID != vuln.ID {
		t.Fatalf("updated entry = %+v", entries[0])
	}

	listed, _, err := server.CallTool(ctx, builtin.ToolListTestCoverage, map[string]interface{}{"outcome": "finding_recorded"})
	if err != nil || listed == nil || listed.IsError {
		t.Fatalf("list result=%#v err=%v", listed, err)
	}
	text := toolResultText(listed)
	for _, want := range []string{"agent_reported", "POST /api/login", "vulnerability_id=" + vuln.ID} {
		if !strings.Contains(text, want) {
			t.Errorf("list missing %q: %s", want, text)
		}
	}
	filtered, _, err := server.CallTool(ctx, builtin.ToolListTestCoverage, map[string]interface{}{"risk_area": "cryptography"})
	if err != nil || filtered == nil || filtered.IsError {
		t.Fatalf("empty filter result=%#v err=%v", filtered, err)
	}
	if !strings.Contains(toolResultText(filtered), "No agent-reported test coverage entries") {
		t.Fatalf("unexpected empty filter output: %s", toolResultText(filtered))
	}
}

func TestTestCoverageToolsValidationAndUnboundConversation(t *testing.T) {
	server, ctx, _, _, _ := newTestCoverageEnv(t, true)
	for _, args := range []map[string]interface{}{
		{"surface": "", "risk_area": "injection", "outcome": "tested_clean"},
		{"surface": "/x", "risk_area": "made_up", "outcome": "tested_clean"},
		{"surface": "/x", "risk_area": "injection", "outcome": "made_up"},
		{"surface": "/x", "risk_area": "injection", "outcome": "tested_clean", "vulnerability_id": "v1"},
	} {
		res, _, err := server.CallTool(ctx, builtin.ToolRecordTestCoverage, args)
		if err != nil || res == nil || !res.IsError {
			t.Fatalf("invalid args %v accepted: %#v err=%v", args, res, err)
		}
	}
	res, _, err := server.CallTool(context.Background(), builtin.ToolRecordTestCoverage, map[string]interface{}{
		"surface": "/x", "risk_area": "injection", "outcome": "tested_clean",
	})
	if err != nil || res == nil || !res.IsError {
		t.Fatalf("unbound conversation accepted: %#v err=%v", res, err)
	}
}

func TestTestCoverageToolsAuthorizationRequiresProjectPermissions(t *testing.T) {
	_, _, db, _, conv := newTestCoverageEnv(t, true)
	user, err := db.CreateRBACUser("coverage-user", "Coverage User", "hash", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	authorize := mcpToolAuthorizer(db)
	ctxBase := mcp.WithMCPConversationID(context.Background(), conv.ID)

	readOnly := authctx.NewPrincipal(user.ID, user.Username, database.RBACScopeAll, map[string]bool{"project:read": true})
	readCtx := authctx.WithPrincipal(ctxBase, readOnly)
	if err := authorize(readCtx, builtin.ToolListTestCoverage, nil); err != nil {
		t.Fatalf("project:read should authorize list_test_coverage: %v", err)
	}
	if err := authorize(readCtx, builtin.ToolRecordTestCoverage, nil); err == nil {
		t.Fatal("record_test_coverage was allowed without project:write")
	}

	writer := authctx.NewPrincipal(user.ID, user.Username, database.RBACScopeAll, map[string]bool{"project:write": true})
	writeCtx := authctx.WithPrincipal(ctxBase, writer)
	if err := authorize(writeCtx, builtin.ToolRecordTestCoverage, nil); err != nil {
		t.Fatalf("project:write should authorize record_test_coverage: %v", err)
	}
	if err := authorize(writeCtx, builtin.ToolListTestCoverage, nil); err == nil {
		t.Fatal("list_test_coverage was allowed without project:read")
	}

	// A conversation not bound to a project cannot use the project-scoped tool.
	unbound, err := db.CreateConversation("unbound", database.ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	unboundCtx := authctx.WithPrincipal(mcp.WithMCPConversationID(context.Background(), unbound.ID), writer)
	if err := authorize(unboundCtx, builtin.ToolRecordTestCoverage, nil); err == nil {
		t.Fatal("unbound conversation was allowed to write project-scoped coverage")
	}
}
