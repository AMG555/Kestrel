package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"kestrel/internal/authctx"
	"kestrel/internal/database"
	"kestrel/internal/findingstore"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"

	"go.uber.org/zap"
)

func TestDirectToolExecuteRouteConversationContextContract(t *testing.T) {
	env := newBoundaryAppEnv(t, false, nil)
	db := env.app.DB()
	project, err := db.CreateProject(&database.Project{Name: "Direct Tool Project"})
	if err != nil {
		t.Fatal(err)
	}
	conv, err := db.CreateConversation("direct tool conv", database.ConversationCreateMeta{ProjectID: project.ID})
	if err != nil {
		t.Fatal(err)
	}
	foreignConv, err := db.CreateConversation("direct tool foreign", database.ConversationCreateMeta{ProjectID: project.ID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.UpsertRBACRole("direct-tool-assigned", "Direct Tool Assigned", "test", database.RBACScopeAssigned, []string{"mcp:execute", "agent:execute"}); err != nil {
		t.Fatal(err)
	}
	user := env.createUser(t, "direct-tool-user", "direct-tool-secret", "direct-tool-assigned")
	if err := db.AssignResourceToUser(user.ID, "conversation", conv.ID); err != nil {
		t.Fatal(err)
	}
	userToken := env.login(t, "direct-tool-user", "direct-tool-secret")

	body := `{"arguments":{"hypothesis":"h","action":"a","why":"w","result":"r"}}`
	post := func(token string, headers []string, payload string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/tools/record_decision/execute", strings.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		for _, header := range headers {
			req.Header.Add(mcp.ConversationIDHeader, header)
		}
		rec := httptest.NewRecorder()
		env.app.Router().ServeHTTP(rec, req)
		return rec
	}

	// Valid header binds the conversation for the direct tool route.
	rec := post(userToken, []string{conv.ID}, body)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Recorded decision") {
		t.Fatalf("valid direct tool context = %d %s", rec.Code, rec.Body.String())
	}
	decisions, err := db.ListDecisions(database.DecisionLogFilter{ConversationID: conv.ID}, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(decisions) != 1 {
		t.Fatalf("decisions for bound conversation = %d, want 1", len(decisions))
	}

	// Invalid, duplicate and out-of-scope headers fail closed before dispatch.
	for _, tc := range []struct {
		name    string
		headers []string
		want    string
	}{
		{name: "nonexistent", headers: []string{"does-not-exist"}, want: "does not exist"},
		{name: "duplicate", headers: []string{conv.ID, conv.ID}, want: "exactly once"},
		{name: "empty", headers: []string{"   "}, want: "empty"},
		{name: "foreign", headers: []string{foreignConv.ID}, want: "outside your RBAC scope"},
	} {
		rec := post(userToken, tc.headers, body)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), tc.want) {
			t.Fatalf("%s direct tool context = %d %s", tc.name, rec.Code, rec.Body.String())
		}
	}
	decisions, err = db.ListDecisions(database.DecisionLogFilter{}, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(decisions) != 1 {
		t.Fatalf("rejected direct tool calls dispatched: %d decisions", len(decisions))
	}

	// Explicit conversation_id conflicting with the bound header is refused.
	conflictReq := httptest.NewRequest(http.MethodPost, "/api/tools/record_vulnerability/execute",
		strings.NewReader(`{"arguments":{"conversation_id":"`+foreignConv.ID+`"}}`))
	conflictReq.Header.Set("Content-Type", "application/json")
	conflictReq.Header.Set("Authorization", "Bearer "+env.token)
	conflictReq.Header.Set(mcp.ConversationIDHeader, conv.ID)
	rec = httptest.NewRecorder()
	env.app.Router().ServeHTTP(rec, conflictReq)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "does not match the conversation bound") {
		t.Fatalf("conflicting conversation_id = %d %s", rec.Code, rec.Body.String())
	}
}

func TestRecordVulnerabilityRejectsConversationContextMismatch(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "record-mismatch.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	projectA, err := db.CreateProject(&database.Project{Name: "Project A"})
	if err != nil {
		t.Fatal(err)
	}
	projectB, err := db.CreateProject(&database.Project{Name: "Project B"})
	if err != nil {
		t.Fatal(err)
	}
	convA, err := db.CreateConversation("conv A", database.ConversationCreateMeta{ProjectID: projectA.ID})
	if err != nil {
		t.Fatal(err)
	}
	convB, err := db.CreateConversation("conv B", database.ConversationCreateMeta{ProjectID: projectB.ID})
	if err != nil {
		t.Fatal(err)
	}

	principal := authctx.NewPrincipal("u1", "user", database.RBACScopeAll, map[string]bool{
		"vulnerability:write": true,
		"mcp:execute":         true,
	})

	// Authorization-layer check: bound conversation conflicts with explicit argument.
	authServer := mcp.NewServer(zap.NewNop())
	authServer.SetToolAuthorizer(mcpToolAuthorizer(db))
	authServer.RegisterTool(mcp.Tool{Name: builtin.ToolRecordVulnerability, InputSchema: map[string]interface{}{"type": "object"}}, func(context.Context, map[string]interface{}) (*mcp.ToolResult, error) {
		t.Fatal("tool handler ran despite conversation mismatch")
		return nil, nil
	})
	boundCtx := authctx.WithPrincipal(context.Background(), principal)
	boundCtx = mcp.WithMCPConversationID(boundCtx, convA.ID)
	boundCtx = mcp.WithMCPProjectID(boundCtx, projectA.ID)
	_, _, err = authServer.CallTool(boundCtx, builtin.ToolRecordVulnerability, map[string]interface{}{"conversation_id": convB.ID})
	if err == nil || !strings.Contains(err.Error(), "does not match the conversation bound") {
		t.Fatalf("explicit conversation mismatch error = %v", err)
	}

	// Authorization-layer check: bound project conflicts with explicit conversation's project.
	projectOnlyCtx := authctx.WithPrincipal(context.Background(), principal)
	projectOnlyCtx = mcp.WithMCPProjectID(projectOnlyCtx, projectB.ID)
	_, _, err = authServer.CallTool(projectOnlyCtx, builtin.ToolRecordVulnerability, map[string]interface{}{"conversation_id": convA.ID})
	if err == nil || !strings.Contains(err.Error(), "belongs to project") {
		t.Fatalf("explicit project mismatch error = %v", err)
	}

	// Handler-level check: even without an authorizer, a bound context refuses
	// an explicit conversation id that differs from the bound conversation.
	handlerServer := mcp.NewServer(zap.NewNop())
	handlerServer.SetToolAuthorizer(func(context.Context, string, map[string]interface{}) error { return nil })
	registerRecordVulnerabilityToolWithConfig(handlerServer, db, findingstore.Open(nil, db), zap.NewNop(), nil)
	result, _, err := handlerServer.CallTool(boundCtx, builtin.ToolRecordVulnerability, map[string]interface{}{
		"conversation_id":    convB.ID,
		"title":              "Mismatch finding",
		"description":        "desc",
		"severity":           "high",
		"vulnerability_type": "xss",
		"target":             "https://example.test/",
		"reproduction_steps": "1. step",
		"evidence":           "evidence",
		"impact":             "impact",
		"recommendation":     "fix",
	})
	if err != nil {
		t.Fatalf("handler-level mismatch call error: %v", err)
	}
	if result == nil || !result.IsError || len(result.Content) == 0 || !strings.Contains(result.Content[0].Text, "does not match the conversation bound") {
		t.Fatalf("handler-level mismatch result = %#v", result)
	}
	vulns, err := db.ListVulnerabilities(10, 0, database.VulnerabilityListFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(vulns) != 0 {
		t.Fatalf("mismatched record_vulnerability persisted %d findings", len(vulns))
	}
}
