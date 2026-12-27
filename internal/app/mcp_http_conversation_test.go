package app

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"kestrel/internal/agent"
	"kestrel/internal/authctx"
	"kestrel/internal/config"
	"kestrel/internal/database"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"
	"kestrel/internal/security"

	"go.uber.org/zap"
)

func newMCPContextTestServer(t *testing.T, db *database.DB, called *bool) *mcp.Server {
	t.Helper()
	server := mcp.NewServer(zap.NewNop())
	server.SetToolAuthorizer(mcpToolAuthorizer(db))
	server.RegisterTool(mcp.Tool{
		Name:             builtin.ToolRecordDecision,
		Description:      "test conversation probe",
		ShortDescription: "test conversation probe",
		InputSchema:      map[string]interface{}{"type": "object"},
	}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		if called != nil {
			*called = true
		}
		return &mcp.ToolResult{Content: []mcp.Content{{
			Type: "text",
			Text: "agent=" + agent.ConversationIDFromContext(ctx) + ";mcp=" + mcp.MCPConversationIDFromContext(ctx),
		}}}, nil
	})
	return server
}

func mcpCallBody(tool string, args map[string]interface{}) []byte {
	payload, _ := json.Marshal(map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]interface{}{
			"name":      tool,
			"arguments": args,
		},
	})
	return payload
}

func TestRawHTTPMCPConversationContextContract(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "mcp-context.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	auth := security.NewAuthManager(12)
	generated, err := auth.AttachRBACStore(db)
	if err != nil {
		t.Fatal(err)
	}
	adminToken, _, err := auth.Authenticate("admin", generated)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.UpsertRBACRole("mcp-assigned", "MCP Assigned", "test role", database.RBACScopeAssigned, []string{"mcp:execute", "agent:execute"}); err != nil {
		t.Fatal(err)
	}
	hash, err := security.HashPassword("assigned-secret")
	if err != nil {
		t.Fatal(err)
	}
	user, err := db.CreateRBACUser("mcp-assigned-user", "MCP Assigned", hash, true, []string{"mcp-assigned"})
	if err != nil {
		t.Fatal(err)
	}
	project, err := db.CreateProject(&database.Project{Name: "MCP Context"})
	if err != nil {
		t.Fatal(err)
	}
	ownConv, err := db.CreateConversation("own", database.ConversationCreateMeta{ProjectID: project.ID})
	if err != nil {
		t.Fatal(err)
	}
	foreignConv, err := db.CreateConversation("foreign", database.ConversationCreateMeta{ProjectID: project.ID})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AssignResourceToUser(user.ID, "conversation", ownConv.ID); err != nil {
		t.Fatal(err)
	}
	userToken, _, err := auth.Authenticate("mcp-assigned-user", "assigned-secret")
	if err != nil {
		t.Fatal(err)
	}

	called := false
	server := newMCPContextTestServer(t, db, &called)
	a := &App{
		config:    &config.Config{MCP: config.MCPConfig{AuthHeader: "X-MCP-Token", AuthHeaderValue: "static-secret", AllowGlobalAccess: true}},
		auth:      auth,
		db:        db,
		mcpServer: server,
	}
	call := func(token, conversationHeader string, body []byte) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(body))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if conversationHeader != "" {
			req.Header.Set(mcp.ConversationIDHeader, conversationHeader)
		}
		rec := httptest.NewRecorder()
		a.mcpHandlerWithAuth(rec, req)
		return rec
	}

	// Conversation-bound tools without context fail closed with an actionable hint.
	called = false
	rec := call(userToken, "", mcpCallBody(builtin.ToolRecordDecision, map[string]interface{}{}))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "missing conversation context") || !strings.Contains(rec.Body.String(), mcp.ConversationIDHeader) {
		t.Fatalf("missing conversation context = %d %s", rec.Code, rec.Body.String())
	}
	if called {
		t.Fatal("conversation-bound tool executed without context")
	}

	// A valid authorized header binds both the MCP and agent conversation contexts and project.
	called = false
	rec = call(userToken, ownConv.ID, mcpCallBody(builtin.ToolRecordDecision, map[string]interface{}{}))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "agent="+ownConv.ID) || !strings.Contains(rec.Body.String(), "mcp="+ownConv.ID) {
		t.Fatalf("valid conversation context = %d %s", rec.Code, rec.Body.String())
	}
	if !called {
		t.Fatal("conversation-bound tool did not execute with verified context")
	}

	// A nonexistent conversation fails closed before dispatch, even for global scope.
	called = false
	rec = call(adminToken, "does-not-exist", mcpCallBody(builtin.ToolRecordDecision, map[string]interface{}{}))
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "does not exist") {
		t.Fatalf("nonexistent conversation = %d %s", rec.Code, rec.Body.String())
	}
	if called {
		t.Fatal("tool executed for nonexistent conversation")
	}

	// Another user's conversation fails closed for an assigned-scope principal.
	called = false
	rec = call(userToken, foreignConv.ID, mcpCallBody(builtin.ToolRecordDecision, map[string]interface{}{}))
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "outside your RBAC scope") {
		t.Fatalf("foreign conversation = %d %s", rec.Code, rec.Body.String())
	}
	if called {
		t.Fatal("tool executed for unauthorized conversation")
	}

	// tools/list works without a header, but an invalid supplied header blocks it.
	rec = call(userToken, "", []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("tools/list without header = %d %s", rec.Code, rec.Body.String())
	}
	rec = call(userToken, "does-not-exist", []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("tools/list with invalid header = %d %s", rec.Code, rec.Body.String())
	}

	// Global static service identity still requires an existing conversation.
	req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(mcpCallBody(builtin.ToolRecordDecision, map[string]interface{}{})))
	req.Header.Set("X-MCP-Token", "static-secret")
	req.Header.Set(mcp.ConversationIDHeader, ownConv.ID)
	rec = httptest.NewRecorder()
	a.mcpHandlerWithAuth(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "agent="+ownConv.ID) {
		t.Fatalf("global service valid conversation = %d %s", rec.Code, rec.Body.String())
	}
	req = httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(mcpCallBody(builtin.ToolRecordDecision, map[string]interface{}{})))
	req.Header.Set("X-MCP-Token", "static-secret")
	req.Header.Set(mcp.ConversationIDHeader, "does-not-exist")
	rec = httptest.NewRecorder()
	a.mcpHandlerWithAuth(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("global service invalid conversation = %d %s", rec.Code, rec.Body.String())
	}
}

func TestPrepareMCPHTTPRequestRejectsMalformedHeadersAndBindsProject(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "mcp-header.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	project, err := db.CreateProject(&database.Project{Name: "Header Project"})
	if err != nil {
		t.Fatal(err)
	}
	conv, err := db.CreateConversation("header conv", database.ConversationCreateMeta{ProjectID: project.ID})
	if err != nil {
		t.Fatal(err)
	}
	principal := authctx.NewPrincipal("u1", "user", database.RBACScopeAll, map[string]bool{"mcp:execute": true})
	baseCtx := authctx.WithPrincipal(context.Background(), principal)

	for name, values := range map[string][]string{
		"empty":      {""},
		"whitespace": {"   "},
		"duplicate":  {conv.ID, conv.ID},
	} {
		req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{}`)).WithContext(baseCtx)
		for _, value := range values {
			req.Header.Add(mcp.ConversationIDHeader, value)
		}
		rec := httptest.NewRecorder()
		if _, ok := prepareMCPHTTPRequest(rec, req, db); ok || rec.Code != http.StatusForbidden {
			t.Fatalf("%s header accepted: ok=%v status=%d body=%s", name, ok, rec.Code, rec.Body.String())
		}
	}

	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{}`)).WithContext(baseCtx)
	req.Header.Set(mcp.ConversationIDHeader, conv.ID)
	rec := httptest.NewRecorder()
	prepared, ok := prepareMCPHTTPRequest(rec, req, db)
	if !ok {
		t.Fatalf("valid header rejected: %d %s", rec.Code, rec.Body.String())
	}
	if got := agent.ConversationIDFromContext(prepared.Context()); got != conv.ID {
		t.Fatalf("agent conversation = %q, want %q", got, conv.ID)
	}
	if got := mcp.MCPConversationIDFromContext(prepared.Context()); got != conv.ID {
		t.Fatalf("mcp conversation = %q, want %q", got, conv.ID)
	}
	if got := mcp.MCPProjectIDFromContext(prepared.Context()); got != project.ID {
		t.Fatalf("mcp project = %q, want %q", got, project.ID)
	}

	req = httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{}`)).WithContext(baseCtx)
	rec = httptest.NewRecorder()
	prepared, ok = prepareMCPHTTPRequest(rec, req, db)
	if !ok || prepared != req {
		t.Fatal("request without conversation header should pass through unchanged")
	}
}

func TestAPIMCPRouteConversationContextContract(t *testing.T) {
	env := newBoundaryAppEnv(t, false, nil)
	db := env.app.DB()
	project, err := db.CreateProject(&database.Project{Name: "API MCP Project"})
	if err != nil {
		t.Fatal(err)
	}
	conv, err := db.CreateConversation("api mcp conv", database.ConversationCreateMeta{ProjectID: project.ID})
	if err != nil {
		t.Fatal(err)
	}
	foreignConv, err := db.CreateConversation("api mcp foreign", database.ConversationCreateMeta{ProjectID: project.ID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.UpsertRBACRole("api-mcp-assigned", "API MCP Assigned", "test", database.RBACScopeAssigned, []string{"mcp:execute", "agent:execute"}); err != nil {
		t.Fatal(err)
	}
	user := env.createUser(t, "api-mcp-user", "api-mcp-secret", "api-mcp-assigned")
	if err := db.AssignResourceToUser(user.ID, "conversation", conv.ID); err != nil {
		t.Fatal(err)
	}
	userToken := env.login(t, "api-mcp-user", "api-mcp-secret")

	body := string(mcpCallBody(builtin.ToolRecordDecision, map[string]interface{}{
		"hypothesis": "h", "action": "a", "why": "w", "result": "r",
	}))
	post := func(token, conversationHeader, payload string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/mcp", strings.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		if conversationHeader != "" {
			req.Header.Set(mcp.ConversationIDHeader, conversationHeader)
		}
		rec := httptest.NewRecorder()
		env.app.Router().ServeHTTP(rec, req)
		return rec
	}

	rec := post(userToken, "", body)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "missing conversation context") || !strings.Contains(rec.Body.String(), mcp.ConversationIDHeader) {
		t.Fatalf("missing context = %d %s", rec.Code, rec.Body.String())
	}
	rec = post(userToken, conv.ID, body)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Recorded decision") {
		t.Fatalf("valid context = %d %s", rec.Code, rec.Body.String())
	}
	rec = post(userToken, foreignConv.ID, body)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "outside your RBAC scope") {
		t.Fatalf("foreign context = %d %s", rec.Code, rec.Body.String())
	}
	rec = post(env.token, "missing-conversation", body)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "does not exist") {
		t.Fatalf("admin nonexistent context = %d %s", rec.Code, rec.Body.String())
	}
}
