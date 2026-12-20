package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kestrel/internal/audit"
	"kestrel/internal/config"
	"kestrel/internal/database"
	"kestrel/internal/demoguard"
	"kestrel/internal/security"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

type interceptionAPITestEnv struct {
	router    *gin.Engine
	db        *database.DB
	cfg       *config.Config
	agent     *AgentHandler
	project   *ProjectHandler
	conv      *database.Conversation
	proj      *database.Project
	projectID string
}

func newInterceptionAPITestEnv(t *testing.T, configure func(*config.Config), session security.Session) *interceptionAPITestEnv {
	t.Helper()
	gin.SetMode(gin.TestMode)
	demoguard.SetGlobal(nil)
	t.Cleanup(func() { demoguard.SetGlobal(nil) })
	db, err := database.NewDB(filepath.Join(t.TempDir(), "interception-api.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	cfg := &config.Config{}
	if configure != nil {
		configure(cfg)
	}
	manager := NewHITLManager(db, zap.NewNop())
	if err := manager.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	conv, err := db.CreateConversation("interception api", database.ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	proj, err := db.CreateProject(&database.Project{
		Name:      "Interception API Project",
		ScopeJSON: `{"targets":["example.com"]}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	auditSvc := audit.NewService(db, cfg, zap.NewNop())
	agent := &AgentHandler{db: db, logger: zap.NewNop(), hitlManager: manager, config: cfg, audit: auditSvc}
	projectHandler := NewProjectHandler(db, zap.NewNop())
	projectHandler.SetAudit(auditSvc)
	projectHandler.SetInterceptionConfig(cfg)

	router := gin.New()
	router.Use(func(c *gin.Context) {
		if session.UserID != "" {
			c.Set(security.ContextSessionKey, session)
			c.Set(security.ContextUsernameKey, session.Username)
		}
		c.Next()
	})
	router.GET("/hitl/turbo", agent.GetHITLTurbo)
	router.PUT("/hitl/turbo", agent.UpdateHITLTurbo)
	router.GET("/projects/:id/scope-gate", projectHandler.GetProjectScopeGate)
	router.PUT("/projects/:id/scope-gate", projectHandler.UpdateProjectScopeGate)
	return &interceptionAPITestEnv{
		router: router, db: db, cfg: cfg, agent: agent, project: projectHandler,
		conv: conv, proj: proj, projectID: proj.ID,
	}
}

func adminInterceptionSession() security.Session {
	return security.Session{
		UserID: "u-admin", Username: "alice", Scope: database.RBACScopeAll,
		Permissions: map[string]bool{"hitl:read": true, "hitl:write": true, "project:read": true, "project:write": true},
	}
}

func doInterceptionJSON(t *testing.T, router *gin.Engine, method, path string, body interface{}) *httptest.ResponseRecorder {
	t.Helper()
	var reader *strings.Reader
	if body == nil {
		reader = strings.NewReader("")
	} else if raw, ok := body.(string); ok {
		reader = strings.NewReader(raw)
	} else {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		reader = strings.NewReader(string(b))
	}
	req := httptest.NewRequest(method, path, reader)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

func TestInterceptionControlsFailClosedWhenDisabledOrInDemo(t *testing.T) {
	env := newInterceptionAPITestEnv(t, nil, adminInterceptionSession())
	// Off by default: both turbo and scope-gate controls refuse with 403.
	for _, tc := range []struct {
		method, path string
		body         interface{}
	}{
		{http.MethodGet, "/hitl/turbo?conversationId=" + env.conv.ID, nil},
		{http.MethodPut, "/hitl/turbo", map[string]interface{}{"conversationId": env.conv.ID, "enabled": true}},
		{http.MethodGet, "/projects/" + env.projectID + "/scope-gate", nil},
		{http.MethodPut, "/projects/" + env.projectID + "/scope-gate", map[string]interface{}{"enabled": true}},
	} {
		rec := doInterceptionJSON(t, env.router, tc.method, tc.path, tc.body)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "not enabled") {
			t.Fatalf("%s %s disabled = %d %s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}

	// Enabled configuration, then demo guard refuses every control in both directions.
	env = newInterceptionAPITestEnv(t, func(cfg *config.Config) {
		cfg.Interception.Enabled = true
		cfg.Interception.Turbo.Enabled = true
	}, adminInterceptionSession())
	demoguard.SetGlobal(demoguard.New(demoguard.Config{Enabled: true}))
	for _, tc := range []struct {
		method, path string
		body         interface{}
	}{
		{http.MethodGet, "/hitl/turbo?conversationId=" + env.conv.ID, nil},
		{http.MethodPut, "/hitl/turbo", map[string]interface{}{"conversationId": env.conv.ID, "enabled": true}},
		{http.MethodGet, "/projects/" + env.projectID + "/scope-gate", nil},
		{http.MethodPut, "/projects/" + env.projectID + "/scope-gate", map[string]interface{}{"enabled": true}},
	} {
		rec := doInterceptionJSON(t, env.router, tc.method, tc.path, tc.body)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "demo") {
			t.Fatalf("%s %s demo = %d %s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}
	demoguard.SetGlobal(nil)
	if gate, _ := env.db.GetProjectScopeGate(env.projectID); gate.Enabled {
		t.Fatal("demo PUT mutated scope gate")
	}
	if state, _ := env.db.GetHitlTurboState(env.conv.ID, time.Now()); state != nil {
		t.Fatalf("demo PUT mutated turbo state: %+v", state)
	}

	// Nil handler fails closed with 503 rather than panicking.
	var nilAgent *AgentHandler
	var nilProject *ProjectHandler
	router := gin.New()
	router.GET("/hitl/turbo", nilAgent.GetHITLTurbo)
	router.PUT("/hitl/turbo", nilAgent.UpdateHITLTurbo)
	router.GET("/projects/:id/scope-gate", nilProject.GetProjectScopeGate)
	router.PUT("/projects/:id/scope-gate", nilProject.UpdateProjectScopeGate)
	rec := doInterceptionJSON(t, router, http.MethodGet, "/hitl/turbo?conversationId=x", nil)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("nil agent turbo = %d %s", rec.Code, rec.Body.String())
	}
	rec = doInterceptionJSON(t, router, http.MethodGet, "/projects/p1/scope-gate", nil)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("nil project scope gate = %d %s", rec.Code, rec.Body.String())
	}
}

func TestHITLTurboAPIPersistsValidatesAndAudits(t *testing.T) {
	env := newInterceptionAPITestEnv(t, func(cfg *config.Config) {
		cfg.Interception.Enabled = true
		cfg.Interception.Turbo.Enabled = false
	}, adminInterceptionSession())
	// Interception enabled but turbo not configured: GET reports availability false;
	// enabling is refused fail-closed.
	rec := doInterceptionJSON(t, env.router, http.MethodGet, "/hitl/turbo?conversationId="+env.conv.ID, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET turbo disabled config = %d %s", rec.Code, rec.Body.String())
	}
	var got map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["turboEnabled"] != false || got["enabled"] != false || got["effective"] != false {
		t.Fatalf("disabled turbo response = %+v", got)
	}
	rec = doInterceptionJSON(t, env.router, http.MethodPut, "/hitl/turbo", map[string]interface{}{"conversationId": env.conv.ID, "enabled": true})
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "turbo approval is not enabled") {
		t.Fatalf("PUT turbo disabled config = %d %s", rec.Code, rec.Body.String())
	}

	// Configure turbo with a default and maximum TTL.
	env = newInterceptionAPITestEnv(t, func(cfg *config.Config) {
		cfg.Interception.Enabled = true
		cfg.Interception.Turbo.Enabled = true
		cfg.Interception.Turbo.DefaultTTLSeconds = 60
		cfg.Interception.Turbo.MaxTTLSeconds = 120
	}, adminInterceptionSession())

	rec = doInterceptionJSON(t, env.router, http.MethodGet, "/hitl/turbo", nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("GET missing conversationId = %d", rec.Code)
	}
	rec = doInterceptionJSON(t, env.router, http.MethodGet, "/hitl/turbo?conversationId=missing", nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET unknown conversation = %d %s", rec.Code, rec.Body.String())
	}
	rec = doInterceptionJSON(t, env.router, http.MethodPut, "/hitl/turbo", "{not-json")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("PUT bad JSON = %d %s", rec.Code, rec.Body.String())
	}
	rec = doInterceptionJSON(t, env.router, http.MethodPut, "/hitl/turbo", map[string]interface{}{"conversationId": env.conv.ID, "enabled": true, "ttlSeconds": -1})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("PUT negative ttl = %d %s", rec.Code, rec.Body.String())
	}
	rec = doInterceptionJSON(t, env.router, http.MethodPut, "/hitl/turbo", map[string]interface{}{"conversationId": env.conv.ID, "enabled": true, "ttlSeconds": 121})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("PUT over max ttl = %d %s", rec.Code, rec.Body.String())
	}

	// Enabling without an explicit TTL uses the configured default.
	rec = doInterceptionJSON(t, env.router, http.MethodPut, "/hitl/turbo", map[string]interface{}{"conversationId": env.conv.ID, "enabled": true})
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT enable = %d %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["enabled"] != true || got["effective"] != true || got["ttlSeconds"].(float64) != 60 || got["activatedBy"] != "alice" || got["expiresAt"] == nil {
		t.Fatalf("enable response = %+v", got)
	}
	state, err := env.db.GetHitlTurboState(env.conv.ID, time.Now())
	if err != nil || state == nil || !state.Enabled || !state.Effective || state.TTLSeconds != 60 || state.ActivatedBy != "alice" {
		t.Fatalf("persisted state = %+v err=%v", state, err)
	}

	// GET reflects persisted state.
	rec = doInterceptionJSON(t, env.router, http.MethodGet, "/hitl/turbo?conversationId="+env.conv.ID, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET enabled = %d %s", rec.Code, rec.Body.String())
	}
	got = nil
	_ = json.Unmarshal(rec.Body.Bytes(), &got)
	if got["enabled"] != true || got["effective"] != true || got["turboEnabled"] != true {
		t.Fatalf("GET enabled response = %+v", got)
	}

	// Explicit max TTL accepted, disabling clears effectiveness.
	rec = doInterceptionJSON(t, env.router, http.MethodPut, "/hitl/turbo", map[string]interface{}{"conversationId": env.conv.ID, "enabled": true, "ttlSeconds": 120})
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT max ttl = %d %s", rec.Code, rec.Body.String())
	}
	rec = doInterceptionJSON(t, env.router, http.MethodPut, "/hitl/turbo", map[string]interface{}{"conversationId": env.conv.ID, "enabled": false})
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT disable = %d %s", rec.Code, rec.Body.String())
	}
	got = nil
	_ = json.Unmarshal(rec.Body.Bytes(), &got)
	if got["enabled"] != false || got["effective"] != false || got["ttlSeconds"].(float64) != 0 {
		t.Fatalf("disable response = %+v", got)
	}
	state, _ = env.db.GetHitlTurboState(env.conv.ID, time.Now())
	if state == nil || state.Enabled || state.Effective {
		t.Fatalf("disabled persisted state = %+v", state)
	}

	// Each successful flip wrote a platform audit row with actor and conversation.
	logs, err := env.db.ListAuditLogs(database.ListAuditLogsFilter{Action: "turbo_toggle", Limit: 20})
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) != 3 {
		t.Fatalf("turbo_toggle audit rows = %d, want 3", len(logs))
	}
	for _, row := range logs {
		if row.Actor != "alice" || row.Category != "hitl" || row.Result != "success" || row.ResourceType != "conversation" || row.ResourceID != env.conv.ID {
			t.Fatalf("audit row = %+v", row)
		}
	}

	// A caller without access to the conversation is refused even with a valid body.
	otherSession := security.Session{UserID: "u-other", Username: "mallory", Scope: database.RBACScopeAssigned}
	other := newInterceptionAPITestEnv(t, func(cfg *config.Config) {
		cfg.Interception.Enabled = true
		cfg.Interception.Turbo.Enabled = true
	}, otherSession)
	rec = doInterceptionJSON(t, other.router, http.MethodGet, "/hitl/turbo?conversationId="+other.conv.ID, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("assigned non-owner GET turbo = %d %s", rec.Code, rec.Body.String())
	}
	rec = doInterceptionJSON(t, other.router, http.MethodPut, "/hitl/turbo", map[string]interface{}{"conversationId": other.conv.ID, "enabled": true})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("assigned non-owner PUT turbo = %d %s", rec.Code, rec.Body.String())
	}
	if state, _ := other.db.GetHitlTurboState(other.conv.ID, time.Now()); state != nil {
		t.Fatalf("unauthorized PUT mutated state: %+v", state)
	}
	// No session at all is refused too.
	anon := newInterceptionAPITestEnv(t, func(cfg *config.Config) {
		cfg.Interception.Enabled = true
		cfg.Interception.Turbo.Enabled = true
	}, security.Session{})
	rec = doInterceptionJSON(t, anon.router, http.MethodGet, "/hitl/turbo?conversationId="+anon.conv.ID, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("anonymous GET turbo = %d %s", rec.Code, rec.Body.String())
	}
}

func TestProjectScopeGateAPIPersistsValidatesAndAudits(t *testing.T) {
	env := newInterceptionAPITestEnv(t, func(cfg *config.Config) {
		cfg.Interception.Enabled = true
	}, adminInterceptionSession())
	rec := doInterceptionJSON(t, env.router, http.MethodGet, "/projects/"+env.projectID+"/scope-gate", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET default gate = %d %s", rec.Code, rec.Body.String())
	}
	var gate database.ProjectScopeGate
	if err := json.Unmarshal(rec.Body.Bytes(), &gate); err != nil {
		t.Fatal(err)
	}
	if gate.ProjectID != env.projectID || gate.Enabled {
		t.Fatalf("default gate = %+v", gate)
	}

	rec = doInterceptionJSON(t, env.router, http.MethodPut, "/projects/"+env.projectID+"/scope-gate", "{bad")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("PUT bad JSON = %d %s", rec.Code, rec.Body.String())
	}
	rec = doInterceptionJSON(t, env.router, http.MethodPut, "/projects/"+env.projectID+"/scope-gate", map[string]interface{}{"enabled": true})
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT enable = %d %s", rec.Code, rec.Body.String())
	}
	gate = database.ProjectScopeGate{}
	if err := json.Unmarshal(rec.Body.Bytes(), &gate); err != nil {
		t.Fatal(err)
	}
	if !gate.Enabled || gate.UpdatedBy != "alice" || gate.ProjectID != env.projectID || gate.UpdatedAt.IsZero() {
		t.Fatalf("enabled gate response = %+v", gate)
	}
	persisted, err := env.db.GetProjectScopeGate(env.projectID)
	if err != nil || persisted == nil || !persisted.Enabled || persisted.UpdatedBy != "alice" {
		t.Fatalf("persisted gate = %+v err=%v", persisted, err)
	}

	rec = doInterceptionJSON(t, env.router, http.MethodPut, "/projects/"+env.projectID+"/scope-gate", map[string]interface{}{"enabled": false})
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT disable = %d %s", rec.Code, rec.Body.String())
	}
	persisted, _ = env.db.GetProjectScopeGate(env.projectID)
	if persisted == nil || persisted.Enabled || persisted.UpdatedBy != "alice" {
		t.Fatalf("disabled gate = %+v", persisted)
	}

	logs, err := env.db.ListAuditLogs(database.ListAuditLogsFilter{Action: "scope_gate_toggle", Limit: 20})
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) != 2 {
		t.Fatalf("scope_gate_toggle audit rows = %d, want 2", len(logs))
	}
	for _, row := range logs {
		if row.Actor != "alice" || row.Category != "project" || row.ResourceType != "project" || row.ResourceID != env.projectID {
			t.Fatalf("audit row = %+v", row)
		}
	}

	rec = doInterceptionJSON(t, env.router, http.MethodGet, "/projects/missing/scope-gate", nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET missing project = %d %s", rec.Code, rec.Body.String())
	}

	// A scoped caller without project assignment is refused.
	otherSession := security.Session{UserID: "u-other", Username: "mallory", Scope: database.RBACScopeAssigned}
	other := newInterceptionAPITestEnv(t, func(cfg *config.Config) {
		cfg.Interception.Enabled = true
	}, otherSession)
	rec = doInterceptionJSON(t, other.router, http.MethodGet, "/projects/"+other.projectID+"/scope-gate", nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unassigned GET gate = %d %s", rec.Code, rec.Body.String())
	}
	rec = doInterceptionJSON(t, other.router, http.MethodPut, "/projects/"+other.projectID+"/scope-gate", map[string]interface{}{"enabled": true})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unassigned PUT gate = %d %s", rec.Code, rec.Body.String())
	}
	if gate, _ := other.db.GetProjectScopeGate(other.projectID); gate.Enabled {
		t.Fatal("unauthorized PUT mutated scope gate")
	}
}
