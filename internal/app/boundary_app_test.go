package app

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kestrel/internal/config"
	"kestrel/internal/database"
	"kestrel/internal/demoguard"
	"kestrel/internal/logger"
	"kestrel/internal/mcp/builtin"
	"kestrel/internal/security"
	"kestrel/internal/traffic"

	"go.uber.org/zap"
)

type boundaryAppEnv struct {
	app   *App
	cfg   *config.Config
	token string
}

func newBoundaryAppEnv(t *testing.T, demo bool, configure func(*config.Config)) *boundaryAppEnv {
	t.Helper()
	if demo {
		demoguard.SetGlobal(demoguard.New(demoguard.Config{Enabled: true, Channel: "demo"}))
	} else {
		demoguard.SetGlobal(nil)
	}
	t.Cleanup(func() { demoguard.SetGlobal(nil) })

	dir := t.TempDir()
	cfg, err := config.Load(filepath.Join("..", "..", "config.example.yaml"))
	if err != nil {
		t.Fatalf("load shipped example config: %v", err)
	}
	cfg.Version = "test-boundary"
	cfg.Database.Path = filepath.Join(dir, "kestrel.db")
	cfg.Database.KnowledgeDBPath = ""
	cfg.Auth.JWTSecret = "test-secret-that-is-long-enough-for-jwt-signing-123456"
	cfg.Agent.WorkspaceRootDir = filepath.Join(dir, "workspace")
	cfg.Log.DiagnosticDisabled = true
	cfg.Security.AuthSessionFile = ""
	cfg.Knowledge.BasePath = filepath.Join(dir, "knowledge")
	if configure != nil {
		configure(cfg)
	}
	// Bootstrap the built-in admin with a known hash before New so startup does
	// not generate and print a random bootstrap password.
	hash, err := security.HashPassword("admin-secret")
	if err != nil {
		t.Fatal(err)
	}
	seedDB, err := database.NewDB(cfg.Database.Path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	if err := seedDB.BootstrapRBAC(hash, security.PermissionCatalog); err != nil {
		_ = seedDB.Close()
		t.Fatal(err)
	}
	if err := seedDB.Close(); err != nil {
		t.Fatal(err)
	}
	log := logger.New("error", filepath.Join(dir, "app.log"))
	application, err := New(cfg, log, "")
	if err != nil {
		_ = log.Close()
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() {
		application.Shutdown()
		_ = log.Close()
	})
	token, _, err := application.Auth().Authenticate("admin", "admin-secret")
	if err != nil {
		t.Fatalf("authenticate admin: %v", err)
	}
	return &boundaryAppEnv{app: application, cfg: cfg, token: token}
}

func (e *boundaryAppEnv) createUser(t *testing.T, username, password string, roles ...string) *database.RBACUser {
	t.Helper()
	hash, err := security.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	user, err := e.app.DB().CreateRBACUser(username, username, hash, true, roles)
	if err != nil {
		t.Fatalf("create user %s: %v", username, err)
	}
	return user
}

func (e *boundaryAppEnv) login(t *testing.T, username, password string) string {
	t.Helper()
	token, _, err := e.app.Auth().Authenticate(username, password)
	if err != nil {
		t.Fatalf("login %s: %v", username, err)
	}
	return token
}

func (e *boundaryAppEnv) request(t *testing.T, method, path, token, body string) *httptest.ResponseRecorder {
	t.Helper()
	var reader *strings.Reader
	if body == "" {
		reader = strings.NewReader("")
	} else {
		reader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, reader)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	e.app.Router().ServeHTTP(rec, req)
	return rec
}

func TestBoundaryZeroConfigDefaultsAndToolCount(t *testing.T) {
	env := newBoundaryAppEnv(t, false, nil)
	if env.cfg.Interception.Enabled || env.cfg.Interception.Turbo.Enabled {
		t.Fatal("interception or turbo enabled by default")
	}
	if env.cfg.Exploration.Enabled || env.cfg.Traffic.IngestEnabled {
		t.Fatal("exploration or traffic ingest enabled by default")
	}

	rec := env.request(t, http.MethodGet, "/api/healthz", "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("healthz = %d %s", rec.Code, rec.Body.String())
	}
	var health struct {
		Tools []string `json:"tools"`
		Demo  bool     `json:"demo"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &health); err != nil {
		t.Fatal(err)
	}
	if health.Demo || len(health.Tools) != 160 {
		t.Fatalf("zero-config health demo=%v tools=%d, want 160", health.Demo, len(health.Tools))
	}
	for _, tool := range health.Tools {
		if strings.HasPrefix(tool, "exploration") {
			t.Fatalf("zero-config registered opt-in exploration tool %s", tool)
		}
		switch tool {
		case builtin.ToolRecordExplorationNode, builtin.ToolLinkExplorationNodes, builtin.ToolAddExplorationIntent,
			builtin.ToolClaimExplorationIntent, builtin.ToolUpdateExplorationIntent, builtin.ToolGetExplorationGraph:
			t.Fatalf("zero-config registered opt-in tool %s", tool)
		}
	}

	// The ingest endpoint exists but refuses fail-closed while disabled.
	body := `{"source":"browser","exchanges":[{"method":"GET","url":"https://example.test/"}]}`
	rec = env.request(t, http.MethodPost, "/api/traffic/ingest", env.token, body)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "not enabled") {
		t.Fatalf("disabled ingest = %d %s", rec.Code, rec.Body.String())
	}
	if n, err := env.app.trafficStore.Count(t.Context()); err != nil || n != 0 {
		t.Fatalf("disabled ingest stored count=%d err=%v", n, err)
	}

	// Interception controls refuse fail-closed while disabled.
	proj, err := env.app.DB().CreateProject(&database.Project{Name: "Disabled", ScopeJSON: `{"targets":["example.com"]}`})
	if err != nil {
		t.Fatal(err)
	}
	conv, err := env.app.DB().CreateConversation("disabled", database.ConversationCreateMeta{ProjectID: proj.ID})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		method, path, body string
	}{
		{http.MethodGet, "/api/hitl/turbo?conversationId=" + conv.ID, ""},
		{http.MethodPut, "/api/hitl/turbo", `{"conversationId":"` + conv.ID + `","enabled":true}`},
		{http.MethodGet, "/api/projects/" + proj.ID + "/scope-gate", ""},
		{http.MethodPut, "/api/projects/" + proj.ID + "/scope-gate", `{"enabled":true}`},
	} {
		rec := env.request(t, tc.method, tc.path, env.token, tc.body)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "not enabled") {
			t.Fatalf("%s %s = %d %s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}
}

func TestBoundaryInterceptionAndIngestRBACAndAudit(t *testing.T) {
	env := newBoundaryAppEnv(t, false, func(cfg *config.Config) {
		cfg.Interception.Enabled = true
		cfg.Interception.Turbo.Enabled = true
		cfg.Interception.Turbo.DefaultTTLSeconds = 60
		cfg.Interception.Turbo.MaxTTLSeconds = 120
		cfg.Traffic.IngestEnabled = true
	})
	db := env.app.DB()
	proj, err := db.CreateProject(&database.Project{Name: "Scoped", ScopeJSON: `{"targets":["example.com"]}`})
	if err != nil {
		t.Fatal(err)
	}
	conv, err := db.CreateConversation("scoped task", database.ConversationCreateMeta{ProjectID: proj.ID})
	if err != nil {
		t.Fatal(err)
	}
	viewer := env.createUser(t, "viewer", "viewer-secret", database.RBACSystemRoleViewer)
	operator := env.createUser(t, "operator", "operator-secret", database.RBACSystemRoleOperator)
	env.createUser(t, "auditor", "auditor-secret", database.RBACSystemRoleAuditor)
	viewerToken := env.login(t, "viewer", "viewer-secret")
	operatorToken := env.login(t, "operator", "operator-secret")
	auditorToken := env.login(t, "auditor", "auditor-secret")

	// Viewer has hitl:read but assigned scope: an unassigned conversation is
	// refused by the handler before reading any state.
	rec := env.request(t, http.MethodGet, "/api/hitl/turbo?conversationId="+conv.ID, viewerToken, "")
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "access denied") {
		t.Fatalf("unassigned viewer GET turbo = %d %s", rec.Code, rec.Body.String())
	}
	if err := db.AssignResourceToUser(viewer.ID, "conversation", conv.ID); err != nil {
		t.Fatal(err)
	}
	rec = env.request(t, http.MethodGet, "/api/hitl/turbo?conversationId="+conv.ID, viewerToken, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("assigned viewer GET turbo = %d %s", rec.Code, rec.Body.String())
	}
	rec = env.request(t, http.MethodPut, "/api/hitl/turbo", viewerToken, `{"conversationId":"`+conv.ID+`","enabled":true}`)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "hitl:write") {
		t.Fatalf("viewer PUT turbo = %d %s", rec.Code, rec.Body.String())
	}
	if state, _ := db.GetHitlTurboState(conv.ID, timeNowUTC()); state != nil {
		t.Fatalf("viewer mutated turbo state: %+v", state)
	}

	// Project scope-gate follows project:read/write plus resource assignment.
	rec = env.request(t, http.MethodGet, "/api/projects/"+proj.ID+"/scope-gate", viewerToken, "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unassigned viewer GET scope gate = %d %s", rec.Code, rec.Body.String())
	}
	if err := db.AssignResourceToUser(viewer.ID, "project", proj.ID); err != nil {
		t.Fatal(err)
	}
	rec = env.request(t, http.MethodGet, "/api/projects/"+proj.ID+"/scope-gate", viewerToken, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("assigned viewer GET scope gate = %d %s", rec.Code, rec.Body.String())
	}
	rec = env.request(t, http.MethodPut, "/api/projects/"+proj.ID+"/scope-gate", viewerToken, `{"enabled":true}`)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "project:write") {
		t.Fatalf("viewer PUT scope gate = %d %s", rec.Code, rec.Body.String())
	}

	// Operator has scoped write permissions. Assignment to the project grants
	// access through the conversation->project parent relation as well.
	if err := db.AssignResourceToUser(operator.ID, "project", proj.ID); err != nil {
		t.Fatal(err)
	}
	rec = env.request(t, http.MethodPut, "/api/hitl/turbo", operatorToken, `{"conversationId":"`+conv.ID+`","enabled":true,"ttlSeconds":120}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("operator PUT turbo = %d %s", rec.Code, rec.Body.String())
	}
	var turboResp map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &turboResp); err != nil {
		t.Fatal(err)
	}
	if turboResp["enabled"] != true || turboResp["effective"] != true || turboResp["ttlSeconds"].(float64) != 120 || turboResp["activatedBy"] != "operator" {
		t.Fatalf("operator turbo response = %+v", turboResp)
	}
	rec = env.request(t, http.MethodPut, "/api/projects/"+proj.ID+"/scope-gate", operatorToken, `{"enabled":true}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("operator PUT scope gate = %d %s", rec.Code, rec.Body.String())
	}
	rec = env.request(t, http.MethodGet, "/api/hitl/turbo?conversationId="+conv.ID, env.token, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"effective":true`) {
		t.Fatalf("admin GET turbo = %d %s", rec.Code, rec.Body.String())
	}
	rec = env.request(t, http.MethodGet, "/api/projects/"+proj.ID+"/scope-gate", viewerToken, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"enabled":true`) {
		t.Fatalf("viewer GET enabled scope gate = %d %s", rec.Code, rec.Body.String())
	}

	// Traffic ingest is an admin-only audit:write route: admin succeeds and
	// records an audit row; every other built-in role is refused.
	body := `{"source":"collector","exchanges":[{"method":"GET","url":"https://example.com/?token=secret-value"}]}`
	rec = env.request(t, http.MethodPost, "/api/traffic/ingest", "", body)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous ingest = %d %s", rec.Code, rec.Body.String())
	}
	for name, token := range map[string]string{"viewer": viewerToken, "operator": operatorToken, "auditor": auditorToken} {
		rec = env.request(t, http.MethodPost, "/api/traffic/ingest", token, body)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "audit:write") {
			t.Fatalf("%s ingest = %d %s", name, rec.Code, rec.Body.String())
		}
	}
	rec = env.request(t, http.MethodPost, "/api/traffic/ingest", env.token, body)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin ingest = %d %s", rec.Code, rec.Body.String())
	}
	var ingestResp struct {
		Ingested int    `json:"ingested"`
		Source   string `json:"source"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &ingestResp); err != nil {
		t.Fatal(err)
	}
	if ingestResp.Ingested != 1 || ingestResp.Source != "collector" {
		t.Fatalf("ingest response = %+v", ingestResp)
	}
	exchanges, err := env.app.trafficStore.List(t.Context(), traffic.Filter{})
	if err != nil || len(exchanges) != 1 {
		t.Fatalf("stored exchanges = %d err=%v", len(exchanges), err)
	}
	if strings.Contains(exchanges[0].URL, "secret-value") {
		t.Fatalf("ingested URL was not redacted: %q", exchanges[0].URL)
	}

	// Audit rows capture the actor and resource for each successful flip/batch.
	logs, err := db.ListAuditLogs(database.ListAuditLogsFilter{Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, row := range logs {
		switch row.Action {
		case "turbo_toggle":
			if row.Actor != "operator" || row.ResourceType != "conversation" || row.ResourceID != conv.ID {
				t.Fatalf("turbo audit row = %+v", row)
			}
			found[row.Action] = true
		case "scope_gate_toggle":
			if row.Actor != "operator" || row.ResourceType != "project" || row.ResourceID != proj.ID {
				t.Fatalf("scope gate audit row = %+v", row)
			}
			found[row.Action] = true
		case "ingest":
			if row.Actor != "admin" || row.Category != "traffic" || row.ResourceID != "collector" {
				t.Fatalf("ingest audit row = %+v", row)
			}
			found[row.Action] = true
		}
	}
	for _, action := range []string{"turbo_toggle", "scope_gate_toggle", "ingest"} {
		if !found[action] {
			t.Fatalf("missing audit row for %s in %d rows", action, len(logs))
		}
	}
}

func TestBoundaryHostedDemoRefusesNewCapabilities(t *testing.T) {
	env := newBoundaryAppEnv(t, true, func(cfg *config.Config) {
		cfg.Interception.Enabled = true
		cfg.Interception.Turbo.Enabled = true
		cfg.Exploration.Enabled = true
		cfg.Traffic.IngestEnabled = true
		cfg.Browser.AuthCaptureEnabled = true
	})
	// Even if a deployment config accidentally enables opt-in features, the
	// hosted demo exposes the same bounded baseline toolset and refuses the
	// interception controls themselves.
	rec := env.request(t, http.MethodGet, "/api/healthz", "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("demo healthz = %d %s", rec.Code, rec.Body.String())
	}
	var health struct {
		ToolsRegistered int      `json:"tools_registered"`
		Tools           []string `json:"tools"`
		Demo            bool     `json:"demo"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &health); err != nil {
		t.Fatal(err)
	}
	if !health.Demo || health.ToolsRegistered != 160 || len(health.Tools) != 0 {
		t.Fatalf("demo health = %+v", health)
	}

	db := env.app.DB()
	proj, err := db.CreateProject(&database.Project{Name: "Demo", ScopeJSON: `{"targets":["example.com"]}`})
	if err != nil {
		t.Fatal(err)
	}
	conv, err := db.CreateConversation("demo task", database.ConversationCreateMeta{ProjectID: proj.ID})
	if err != nil {
		t.Fatal(err)
	}
	trafficBody := `{"source":"browser","exchanges":[{"method":"GET","url":"https://example.com/"}]}`
	for _, tc := range []struct {
		method, path, body string
	}{
		{http.MethodPost, "/api/traffic/ingest", trafficBody},
		{http.MethodGet, "/api/traffic", ""},
		{http.MethodGet, "/api/hitl/turbo?conversationId=" + conv.ID, ""},
		{http.MethodPut, "/api/hitl/turbo", `{"conversationId":"` + conv.ID + `","enabled":true}`},
		{http.MethodGet, "/api/projects/" + proj.ID + "/scope-gate", ""},
		{http.MethodPut, "/api/projects/" + proj.ID + "/scope-gate", `{"enabled":true}`},
	} {
		rec := env.request(t, tc.method, tc.path, env.token, tc.body)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"demo":true`) {
			t.Fatalf("demo %s %s = %d %s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}
	if n, err := env.app.trafficStore.Count(t.Context()); err != nil || n != 0 {
		t.Fatalf("demo ingest mutated traffic store: count=%d err=%v", n, err)
	}
	if gate, err := db.GetProjectScopeGate(proj.ID); err != nil || gate.Enabled {
		t.Fatalf("demo mutated scope gate: %+v err=%v", gate, err)
	}
	if state, err := db.GetHitlTurboState(conv.ID, timeNowUTC()); err != nil || state != nil {
		t.Fatalf("demo mutated turbo state: %+v err=%v", state, err)
	}
	// Exploration graph rows were not created by demo mode.
	var graphNodes int
	if err := db.QueryRow(`SELECT COUNT(*) FROM exploration_nodes`).Scan(&graphNodes); err != nil {
		t.Fatal(err)
	}
	if graphNodes != 0 {
		t.Fatalf("demo graph nodes = %d, want 0", graphNodes)
	}
}

func timeNowUTC() time.Time { return time.Now().UTC() }
