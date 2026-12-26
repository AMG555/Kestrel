package app

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kestrel/internal/authctx"
	"kestrel/internal/config"
	"kestrel/internal/database"
	"kestrel/internal/logger"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"
	"kestrel/internal/tasktemplate"

	"go.uber.org/zap"
)

func newTaskTemplateToolServer(t *testing.T, extra []tasktemplate.Template) *mcp.Server {
	t.Helper()
	catalog, err := tasktemplate.NewCatalog(extra)
	if err != nil {
		t.Fatalf("NewCatalog: %v", err)
	}
	server := mcp.NewServer(zap.NewNop())
	registerTaskTemplateTools(server, catalog, zap.NewNop())
	return server
}

func TestTaskTemplateToolsListAndGet(t *testing.T) {
	extra := []tasktemplate.Template{
		{
			ID:          "custom-triage-note",
			Title:       "Custom Triage Note",
			Category:    "triage",
			Summary:     "Operator note for triage follow-up.",
			Instruction: "Attach the operator note to the triage digest.",
			Relations: []tasktemplate.Relation{
				{Kind: tasktemplate.RelationPrerequisite, Target: "findings-triage"},
			},
		},
	}
	server := newTaskTemplateToolServer(t, extra)
	ctx := context.Background()

	result, _, err := server.CallTool(ctx, builtin.ToolListTaskTemplates, map[string]interface{}{})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("list result=%#v err=%v", result, err)
	}
	var listed struct {
		Count      int                            `json:"count"`
		Categories []tasktemplate.CategorySummary `json:"categories"`
		Templates  []struct {
			ID       string `json:"id"`
			Category string `json:"category"`
			Operator bool   `json:"operator"`
		} `json:"templates"`
	}
	if err := json.Unmarshal([]byte(toolResultText(result)), &listed); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	if listed.Count != len(tasktemplate.BuiltinIDs())+1 || len(listed.Templates) != listed.Count {
		t.Fatalf("listed count=%d templates=%d", listed.Count, len(listed.Templates))
	}
	if len(listed.Categories) != 9 {
		t.Fatalf("categories = %+v", listed.Categories)
	}
	operatorSeen := false
	for _, row := range listed.Templates {
		if row.ID == "custom-triage-note" {
			operatorSeen = row.Operator
		} else if row.Operator {
			t.Fatalf("builtin reported as operator: %+v", row)
		}
	}
	if !operatorSeen {
		t.Fatal("operator template not listed with operator=true")
	}

	filtered, _, err := server.CallTool(ctx, builtin.ToolListTaskTemplates, map[string]interface{}{"category": "triage"})
	if err != nil || filtered == nil || filtered.IsError {
		t.Fatalf("filtered list result=%#v err=%v", filtered, err)
	}
	var triage struct {
		Count     int `json:"count"`
		Templates []struct {
			Category string `json:"category"`
		} `json:"templates"`
	}
	if err := json.Unmarshal([]byte(toolResultText(filtered)), &triage); err != nil {
		t.Fatalf("decode filtered: %v", err)
	}
	if triage.Count == 0 || len(triage.Templates) != triage.Count {
		t.Fatalf("triage = %+v", triage)
	}
	for _, row := range triage.Templates {
		if row.Category != "triage" {
			t.Fatalf("filtered returned category %q", row.Category)
		}
	}

	unknownCategory, _, err := server.CallTool(ctx, builtin.ToolListTaskTemplates, map[string]interface{}{"category": "nope"})
	if err != nil || unknownCategory == nil || !unknownCategory.IsError || !strings.Contains(toolResultText(unknownCategory), "unknown task template category") {
		t.Fatalf("unknown category = %#v err=%v", unknownCategory, err)
	}

	shown, _, err := server.CallTool(ctx, builtin.ToolGetTaskTemplate, map[string]interface{}{"id": "recon-surface"})
	if err != nil || shown == nil || shown.IsError {
		t.Fatalf("get result=%#v err=%v", shown, err)
	}
	var detail struct {
		Template  tasktemplate.Template `json:"template"`
		Category  tasktemplate.Category `json:"category"`
		Operator  bool                  `json:"operator"`
		Relations []struct {
			Kind   string `json:"kind"`
			Target string `json:"target"`
			Title  string `json:"title"`
		} `json:"relations"`
	}
	if err := json.Unmarshal([]byte(toolResultText(shown)), &detail); err != nil {
		t.Fatalf("decode get: %v", err)
	}
	if detail.Template.ID != "recon-surface" || detail.Category.ID != "recon" || detail.Operator {
		t.Fatalf("detail = %+v", detail)
	}
	if len(detail.Relations) == 0 || detail.Relations[0].Title == "" {
		t.Fatalf("relations not resolved: %+v", detail.Relations)
	}

	operatorDetail, _, err := server.CallTool(ctx, builtin.ToolGetTaskTemplate, map[string]interface{}{"id": "custom-triage-note"})
	if err != nil || operatorDetail == nil || operatorDetail.IsError {
		t.Fatalf("get operator result=%#v err=%v", operatorDetail, err)
	}
	var op struct {
		Operator  bool `json:"operator"`
		Relations []struct {
			Target string `json:"target"`
			Title  string `json:"title"`
		} `json:"relations"`
	}
	if err := json.Unmarshal([]byte(toolResultText(operatorDetail)), &op); err != nil {
		t.Fatalf("decode operator detail: %v", err)
	}
	if !op.Operator || len(op.Relations) != 1 || op.Relations[0].Target != "findings-triage" || op.Relations[0].Title == "" {
		t.Fatalf("operator detail = %+v", op)
	}

	missing, _, err := server.CallTool(ctx, builtin.ToolGetTaskTemplate, map[string]interface{}{"id": "no-such-template"})
	if err != nil || missing == nil || !missing.IsError || !strings.Contains(toolResultText(missing), "no such task template") {
		t.Fatalf("unknown id = %#v err=%v", missing, err)
	}
	noID, _, err := server.CallTool(ctx, builtin.ToolGetTaskTemplate, nil)
	if err != nil || noID == nil || !noID.IsError || !strings.Contains(toolResultText(noID), "id is required") {
		t.Fatalf("missing id = %#v err=%v", noID, err)
	}
}

func TestTaskTemplateToolsAuthorizationPolicy(t *testing.T) {
	authorize := mcpToolAuthorizer(nil)
	reader := authctx.WithPrincipal(context.Background(), authctx.NewPrincipal("reader", "reader", database.RBACScopeAll, map[string]bool{"workflow:read": true}))
	for _, tool := range []string{builtin.ToolListTaskTemplates, builtin.ToolGetTaskTemplate} {
		if err := authorize(reader, tool, map[string]interface{}{"id": "recon-surface"}); err != nil {
			t.Fatalf("%s denied with workflow:read: %v", tool, err)
		}
	}
	denied := authctx.WithPrincipal(context.Background(), authctx.NewPrincipal("other", "other", database.RBACScopeAll, map[string]bool{"agent:execute": true}))
	for _, tool := range []string{builtin.ToolListTaskTemplates, builtin.ToolGetTaskTemplate} {
		if err := authorize(denied, tool, map[string]interface{}{"id": "recon-surface"}); err == nil {
			t.Fatalf("%s allowed without workflow:read", tool)
		}
	}
}

func TestBoundaryTaskTemplateToolsRegisteredOnlyWhenEnabled(t *testing.T) {
	operatorDir := t.TempDir()
	extra := tasktemplate.Template{
		ID:          "operator-custom",
		Title:       "Operator Custom Template",
		Category:    "triage",
		Summary:     "A custom template loaded from the operator directory.",
		Instruction: "Stay within scope and attach evidence references.",
	}
	raw, err := json.Marshal(extra)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(operatorDir, "operator-custom.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}

	env := newBoundaryAppEnv(t, false, func(cfg *config.Config) {
		cfg.TaskTemplates.Enabled = true
		cfg.TaskTemplates.Dir = operatorDir
	})
	rec := env.request(t, http.MethodGet, "/api/healthz", "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("healthz = %d: %s", rec.Code, rec.Body.String())
	}
	var health struct {
		Tools []string `json:"tools"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &health); err != nil {
		t.Fatal(err)
	}
	if len(health.Tools) != 162 {
		t.Fatalf("task-templates-enabled health tools = %d, want 162", len(health.Tools))
	}
	for _, want := range []string{builtin.ToolListTaskTemplates, builtin.ToolGetTaskTemplate} {
		found := false
		for _, name := range health.Tools {
			if name == want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("task templates enabled health tools did not include %s", want)
		}
	}
}

func TestBoundaryTaskTemplateStartupFailsClosed(t *testing.T) {
	dir := t.TempDir()
	badDir := filepath.Join(dir, "bad-templates")
	if err := os.MkdirAll(badDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(badDir, "broken.json"), []byte("{not-json"), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg, err := config.Load(filepath.Join("..", "..", "config.example.yaml"))
	if err != nil {
		t.Fatalf("load shipped example config: %v", err)
	}
	cfg.Version = "test-task-templates"
	cfg.Database.Path = filepath.Join(dir, "kestrel.db")
	cfg.Database.KnowledgeDBPath = ""
	cfg.Auth.JWTSecret = "test-secret-that-is-long-enough-for-jwt-signing-123456"
	cfg.Agent.WorkspaceRootDir = filepath.Join(dir, "workspace")
	cfg.Log.DiagnosticDisabled = true
	cfg.Security.AuthSessionFile = ""
	cfg.Knowledge.BasePath = filepath.Join(dir, "knowledge")
	cfg.TaskTemplates.Enabled = true
	cfg.TaskTemplates.Dir = badDir

	log := logger.New("error", filepath.Join(dir, "app.log"))
	defer log.Close()
	application, err := New(cfg, log, "")
	if err == nil {
		application.Shutdown()
		t.Fatal("New succeeded with an invalid operator template directory, want fail-closed error")
	}
	if !strings.Contains(err.Error(), "loading task templates") {
		t.Fatalf("New error = %v, want task template load failure", err)
	}
}
