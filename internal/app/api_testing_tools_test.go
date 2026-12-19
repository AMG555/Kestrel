package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kestrel/internal/authctx"
	"kestrel/internal/config"
	"kestrel/internal/database"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"
	"kestrel/internal/project"
	"kestrel/internal/testcoverage"

	"go.uber.org/zap"
)

const apiTestSpec = `
openapi: 3.0.3
info:
  title: Pet API
  version: "1.0"
servers:
  - url: https://api.example.test
security:
  - bearerAuth: []
paths:
  /pets:
    get:
      operationId: listPets
      tags: [pets]
    post:
      operationId: createPet
      tags: [pets]
      requestBody:
        content:
          application/json:
            schema:
              type: object
  /pets/{id}:
    parameters:
      - name: id
        in: path
        required: true
        schema:
          type: string
    get:
      operationId: getPet
      tags: [pets]
    delete:
      operationId: deletePet
      tags: [pets, admin]
  /admin:
    get:
      operationId: adminRoot
      tags: [admin]
      security: []
`

func newAPITestingEnv(t *testing.T, enabled bool, configure func(*config.Config)) (*mcp.Server, context.Context, *database.DB, *database.Project, *database.Conversation, *config.Config) {
	t.Helper()
	db, err := database.NewDB(filepath.Join(t.TempDir(), "apitesting.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	proj, err := db.CreateProject(&database.Project{Name: "API Testing"})
	if err != nil {
		t.Fatal(err)
	}
	conv, err := db.CreateConversation("api-testing", database.ConversationCreateMeta{ProjectID: proj.ID})
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.Agent.WorkspaceRootDir = filepath.Join(t.TempDir(), "workspace")
	cfg.APITesting.Enabled = enabled
	cfg.APITesting.MaxSpecBytes = 64 * 1024
	cfg.APITesting.MaxOperations = 50
	if configure != nil {
		configure(cfg)
	}
	server := mcp.NewServer(zap.NewNop())
	registerAPITestingTools(server, db, cfg, zap.NewNop())
	ctx := mcp.WithMCPConversationID(context.Background(), conv.ID)
	return server, ctx, db, proj, conv, cfg
}

func writeAPITestWorkspaceFile(t *testing.T, cfg *config.Config, projectID, convID, rel, body string) (string, string) {
	t.Helper()
	root := project.WorkspaceRootDir(cfg.Agent.WorkspaceRootDir, projectID, convID)
	if _, err := project.EnsureWorkspace(root); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(body))
	return root, hex.EncodeToString(sum[:])
}

func callJSONTool(t *testing.T, server *mcp.Server, ctx context.Context, name string, args map[string]interface{}) map[string]interface{} {
	t.Helper()
	result, _, err := server.CallTool(ctx, name, args)
	if err != nil || result == nil || result.IsError {
		t.Fatalf("%s failed: result=%#v err=%v text=%s", name, result, err, toolResultText(result))
	}
	var out map[string]interface{}
	if err := json.Unmarshal([]byte(toolResultText(result)), &out); err != nil {
		t.Fatalf("%s output is not JSON: %v\n%s", name, err, toolResultText(result))
	}
	return out
}

func expectToolError(t *testing.T, server *mcp.Server, ctx context.Context, name string, args map[string]interface{}, want string) {
	t.Helper()
	result, _, err := server.CallTool(ctx, name, args)
	if err != nil || result == nil || !result.IsError {
		t.Fatalf("%s args=%v should fail: result=%#v err=%v text=%s", name, args, result, err, toolResultText(result))
	}
	if want != "" && !strings.Contains(toolResultText(result), want) {
		t.Fatalf("%s error = %q, want substring %q", name, toolResultText(result), want)
	}
}

func TestAPITestingToolsDisabledByDefault(t *testing.T) {
	server, _, _, _, _, _ := newAPITestingEnv(t, false, nil)
	for _, name := range []string{
		builtin.ToolIngestAPISpec, builtin.ToolListAPIOperations,
		builtin.ToolRecordAPIOperationTest, builtin.ToolGetAPICoverage,
	} {
		if server.ToolExists(name) {
			t.Fatalf("%s must not register when api_testing.enabled is false", name)
		}
	}
	server2 := mcp.NewServer(zap.NewNop())
	registerAPITestingTools(server2, nil, nil, zap.NewNop())
	if server2.ToolExists(builtin.ToolIngestAPISpec) {
		t.Fatal("api testing tool registered with nil db/config")
	}
}

func TestAPITestingIngestListRecordAndCoverage(t *testing.T) {
	server, ctx, db, proj, conv, cfg := newAPITestingEnv(t, true, nil)
	for _, name := range []string{
		builtin.ToolIngestAPISpec, builtin.ToolListAPIOperations,
		builtin.ToolRecordAPIOperationTest, builtin.ToolGetAPICoverage,
	} {
		if !server.ToolExists(name) {
			t.Fatalf("%s not registered when enabled", name)
		}
	}
	_, sha := writeAPITestWorkspaceFile(t, cfg, proj.ID, conv.ID, "specs/openapi.yaml", apiTestSpec)

	ingested := callJSONTool(t, server, ctx, builtin.ToolIngestAPISpec, map[string]interface{}{"path": "specs/openapi.yaml"})
	inventoryID, _ := ingested["inventory_id"].(string)
	if inventoryID == "" {
		t.Fatalf("missing inventory_id: %+v", ingested)
	}
	if ingested["spec_sha256"] != sha || ingested["operation_count"].(float64) != 5 || ingested["title"] != "Pet API" {
		t.Fatalf("unexpected ingest summary: %+v", ingested)
	}
	preview, _ := ingested["operations_preview"].([]interface{})
	if len(preview) != 5 {
		t.Fatalf("preview operations = %d, want 5", len(preview))
	}
	if got := fmt.Sprint(ingested["notes"]); !strings.Contains(got, "not proof") {
		t.Fatalf("ingest notes missing declared-metadata caveat: %s", got)
	}
	if text := toolResultTextFromJSON(ingested); strings.Contains(text, "servers:") {
		t.Fatalf("raw specification bytes echoed in tool output: %s", text)
	}

	// Before any ledger entry, every declared operation is untested.
	listed := callJSONTool(t, server, ctx, builtin.ToolListAPIOperations, map[string]interface{}{})
	if listed["matched"].(float64) != 5 || listed["count"].(float64) != 5 || listed["truncated"] != false {
		t.Fatalf("unexpected unfiltered list summary: %+v", listed)
	}
	if listed["coverage_provenance"] != testcoverage.ProvenanceAgentReported {
		t.Fatalf("coverage provenance = %v", listed["coverage_provenance"])
	}
	ops, _ := listed["operations"].([]interface{})
	wantOrder := []string{"GET /admin", "GET /pets", "POST /pets", "GET /pets/{id}", "DELETE /pets/{id}"}
	if len(ops) != len(wantOrder) {
		t.Fatalf("listed operations = %d, want %d", len(ops), len(wantOrder))
	}
	for i, want := range wantOrder {
		op := ops[i].(map[string]interface{})
		key := fmt.Sprintf("%s %s", op["method"], op["path"])
		if key != want {
			t.Fatalf("operation[%d] = %s, want %s", i, key, want)
		}
		coverage := op["coverage"].(map[string]interface{})
		if coverage["state"] != apiCoverageStateUntested {
			t.Fatalf("%s initial coverage state = %v, want untested", key, coverage["state"])
		}
	}
	// Declared auth metadata: /admin opted out with security: [].
	adminOp := ops[0].(map[string]interface{})
	if adminOp["auth_required"] != false {
		t.Fatalf("/admin auth_required = %v, want false", adminOp["auth_required"])
	}
	petsGet := ops[1].(map[string]interface{})
	if petsGet["auth_required"] != true || petsGet["coverage"].(map[string]interface{})["provenance"] != testcoverage.ProvenanceAgentReported {
		t.Fatalf("GET /pets metadata = %+v", petsGet)
	}

	// Record tested_clean and skipped risk areas on GET /pets.
	recorded := callJSONTool(t, server, ctx, builtin.ToolRecordAPIOperationTest, map[string]interface{}{
		"inventory_id": inventoryID,
		"method":       "get",
		"path":         "/pets",
		"risk_area":    "sqli",
		"outcome":      "tested",
		"note":         "parameterized query error observed",
	})
	entry := recorded["entry"].(map[string]interface{})
	if entry["surface"] != "GET /pets" || entry["risk_area"] != "injection" || entry["outcome"] != "tested_clean" || entry["provenance"] != "agent_reported" {
		t.Fatalf("recorded entry = %+v", entry)
	}
	callJSONTool(t, server, ctx, builtin.ToolRecordAPIOperationTest, map[string]interface{}{
		"method": "GET", "path": "/pets", "risk_area": "xss", "outcome": "skipped", "note": "no reflection point",
	})
	// blocked is not tested.
	callJSONTool(t, server, ctx, builtin.ToolRecordAPIOperationTest, map[string]interface{}{
		"method": "DELETE", "path": "/pets/{id}", "risk_area": "authorization", "outcome": "blocked", "note": "403 for all identities",
	})

	// Finding-linked coverage requires a finding in this project; cross-project
	// and missing findings are refused.
	expectToolError(t, server, ctx, builtin.ToolRecordAPIOperationTest, map[string]interface{}{
		"method": "GET", "path": "/admin", "risk_area": "authorization", "outcome": "finding_recorded",
	}, "requires vulnerability_id")
	expectToolError(t, server, ctx, builtin.ToolRecordAPIOperationTest, map[string]interface{}{
		"method": "GET", "path": "/admin", "risk_area": "authorization", "outcome": "finding_recorded", "vulnerability_id": "missing",
	}, "was not found")
	other, err := db.CreateProject(&database.Project{Name: "Other"})
	if err != nil {
		t.Fatal(err)
	}
	otherVuln, err := db.CreateVulnerability(&database.Vulnerability{ProjectID: other.ID, Title: "Other", Severity: "high"})
	if err != nil {
		t.Fatal(err)
	}
	expectToolError(t, server, ctx, builtin.ToolRecordAPIOperationTest, map[string]interface{}{
		"method": "GET", "path": "/admin", "risk_area": "authorization", "outcome": "finding_recorded", "vulnerability_id": otherVuln.ID,
	}, "different project")
	vuln, err := db.CreateVulnerability(&database.Vulnerability{ProjectID: proj.ID, Title: "Admin exposed", Severity: "high"})
	if err != nil {
		t.Fatal(err)
	}
	callJSONTool(t, server, ctx, builtin.ToolRecordAPIOperationTest, map[string]interface{}{
		"method": "GET", "path": "/admin", "risk_area": "authorization", "outcome": "finding_recorded", "vulnerability_id": vuln.ID,
	})

	// A plain ledger entry in the shared ledger is matched by canonical method
	// casing; a concrete instance path never matches the templated operation.
	if _, err := db.UpsertTestCoverageEntry(&testcoverage.Entry{
		ProjectID: proj.ID, Surface: "get /pets/{id}", RiskArea: "injection", Outcome: "tested_clean", Note: "shared ledger claim",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.UpsertTestCoverageEntry(&testcoverage.Entry{
		ProjectID: proj.ID, Surface: "GET /pets/42", RiskArea: "injection", Outcome: "tested_clean",
	}); err != nil {
		t.Fatal(err)
	}

	coverage := callJSONTool(t, server, ctx, builtin.ToolGetAPICoverage, map[string]interface{}{})
	if coverage["provenance"] != testcoverage.ProvenanceAgentReported || coverage["machine_observed"] != false {
		t.Fatalf("coverage provenance fields = %+v", coverage)
	}
	summary := coverage["summary"].(map[string]interface{})
	wantSummary := map[string]float64{
		"declared_operations": 5, "tested_operations": 3, "untested_operations": 1,
		"blocked_operations": 1, "skipped_operations": 0, "not_applicable_operations": 0,
		"operations_with_findings": 1,
	}
	for key, want := range wantSummary {
		if summary[key].(float64) != want {
			t.Fatalf("summary[%s] = %v, want %v (summary=%+v)", key, summary[key], want, summary)
		}
	}
	inventories := coverage["inventories"].([]interface{})
	if len(inventories) != 1 {
		t.Fatalf("inventories = %+v", inventories)
	}
	invView := inventories[0].(map[string]interface{})
	untested := invView["untested_operations"].([]interface{})
	if len(untested) != 1 || untested[0].(map[string]interface{})["method"] != "POST" {
		t.Fatalf("untested preview = %+v, want only POST /pets", untested)
	}

	// List filters: state, method, tag, query, path substring, auth_required.
	onlyTested := callJSONTool(t, server, ctx, builtin.ToolListAPIOperations, map[string]interface{}{
		"coverage_state": "tested",
	})
	if onlyTested["matched"].(float64) != 3 {
		t.Fatalf("tested filter matched = %v, want 3", onlyTested["matched"])
	}
	onlyUntested := callJSONTool(t, server, ctx, builtin.ToolListAPIOperations, map[string]interface{}{
		"coverage_state": "untested",
	})
	untestedOps := onlyUntested["operations"].([]interface{})
	if len(untestedOps) != 1 || untestedOps[0].(map[string]interface{})["path"] != "/pets" || untestedOps[0].(map[string]interface{})["method"] != "POST" {
		t.Fatalf("untested filter = %+v", untestedOps)
	}
	onlyBlocked := callJSONTool(t, server, ctx, builtin.ToolListAPIOperations, map[string]interface{}{"coverage_state": "blocked"})
	if onlyBlocked["matched"].(float64) != 1 {
		t.Fatalf("blocked filter matched = %v", onlyBlocked["matched"])
	}
	adminByTag := callJSONTool(t, server, ctx, builtin.ToolListAPIOperations, map[string]interface{}{"tag": "ADMIN"})
	if adminByTag["matched"].(float64) != 2 {
		t.Fatalf("tag filter matched = %v, want 2", adminByTag["matched"])
	}
	adminByTagAndMethod := callJSONTool(t, server, ctx, builtin.ToolListAPIOperations, map[string]interface{}{"tag": "ADMIN", "method": "get"})
	if adminByTagAndMethod["matched"].(float64) != 1 {
		t.Fatalf("tag/method filter matched = %v, want 1", adminByTagAndMethod["matched"])
	}
	noAuth := callJSONTool(t, server, ctx, builtin.ToolListAPIOperations, map[string]interface{}{"auth_required": false})
	if noAuth["matched"].(float64) != 1 {
		t.Fatalf("auth_required=false matched = %v, want 1", noAuth["matched"])
	}
	query := callJSONTool(t, server, ctx, builtin.ToolListAPIOperations, map[string]interface{}{"query": "delete"})
	if query["matched"].(float64) != 1 {
		t.Fatalf("query filter matched = %v, want 1", query["matched"])
	}
	pathSub := callJSONTool(t, server, ctx, builtin.ToolListAPIOperations, map[string]interface{}{"path": "/pets"})
	if pathSub["matched"].(float64) != 4 {
		t.Fatalf("path filter matched = %v, want 4", pathSub["matched"])
	}
	limited := callJSONTool(t, server, ctx, builtin.ToolListAPIOperations, map[string]interface{}{"limit": 2})
	if limited["count"].(float64) != 2 || limited["truncated"] != true || limited["matched"].(float64) != 5 {
		t.Fatalf("limit output = %+v", limited)
	}

	// Re-ingesting the same source updates in place and keeps the inventory id.
	writeAPITestWorkspaceFile(t, cfg, proj.ID, conv.ID, "specs/openapi.yaml", strings.Replace(apiTestSpec, "  /admin:\n    get:\n      operationId: adminRoot\n      tags: [admin]\n      security: []\n", "", 1))
	reingested := callJSONTool(t, server, ctx, builtin.ToolIngestAPISpec, map[string]interface{}{"path": "specs/openapi.yaml"})
	if reingested["inventory_id"] != inventoryID || reingested["operation_count"].(float64) != 4 {
		t.Fatalf("re-ingest = %+v, want same id and 4 ops", reingested)
	}
	coverageAfter := callJSONTool(t, server, ctx, builtin.ToolGetAPICoverage, map[string]interface{}{"inventory_id": inventoryID})
	afterSummary := coverageAfter["summary"].(map[string]interface{})
	if afterSummary["declared_operations"].(float64) != 4 || afterSummary["tested_operations"].(float64) != 2 || afterSummary["blocked_operations"].(float64) != 1 || afterSummary["untested_operations"].(float64) != 1 {
		t.Fatalf("coverage after re-ingest = %+v", afterSummary)
	}
}

func toolResultTextFromJSON(payload map[string]interface{}) string {
	raw, _ := json.Marshal(payload)
	return string(raw)
}

func TestAPITestingValidationPathGuardsAndUnboundConversation(t *testing.T) {
	server, ctx, db, proj, conv, cfg := newAPITestingEnv(t, true, nil)
	root := project.WorkspaceRootDir(cfg.Agent.WorkspaceRootDir, proj.ID, conv.ID)
	if _, err := project.EnsureWorkspace(root); err != nil {
		t.Fatal(err)
	}
	writeAPITestWorkspaceFile(t, cfg, proj.ID, conv.ID, "api.yaml", apiTestSpec)
	if err := os.WriteFile(filepath.Join(root, "oversize.yaml"), []byte(strings.Repeat("a", 64*1024+1)), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "kestrel_deploy_key"), []byte(apiTestSpec), 0o600); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside.yaml")
	if err := os.WriteFile(outside, []byte(apiTestSpec), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "link.yaml")); err != nil {
		t.Fatal(err)
	}

	// Path confinement, credential, symlink and size refusals.
	for _, tc := range []struct {
		path string
		want string
	}{
		{"", "path is required"},
		{outside, "relative"},
		{"../outside.yaml", "escapes"},
		{"link.yaml", "symlink"},
		{"kestrel_deploy_key", "denied credential"},
		{"oversize.yaml", "read cap"},
		{"missing.yaml", "stat"},
	} {
		expectToolError(t, server, ctx, builtin.ToolIngestAPISpec, map[string]interface{}{"path": tc.path}, tc.want)
	}
	_, _ = writeAPITestWorkspaceFile(t, cfg, proj.ID, conv.ID, "not-openapi.yaml", "just: yaml\n")
	expectToolError(t, server, ctx, builtin.ToolIngestAPISpec, map[string]interface{}{"path": "not-openapi.yaml"}, "not an OpenAPI")

	// Recording requires a declared operation; undeclared paths and sibling
	// concrete paths are refused.
	callJSONTool(t, server, ctx, builtin.ToolIngestAPISpec, map[string]interface{}{"path": "api.yaml"})
	for _, args := range []map[string]interface{}{
		{"method": "GET", "path": "/missing", "risk_area": "injection", "outcome": "tested_clean"},
		{"method": "GET", "path": "/pets/42", "risk_area": "injection", "outcome": "tested_clean"},
		{"method": "POST", "path": "/admin", "risk_area": "injection", "outcome": "tested_clean"},
	} {
		expectToolError(t, server, ctx, builtin.ToolRecordAPIOperationTest, args, "not declared")
	}
	for _, args := range []map[string]interface{}{
		{"method": "GET", "path": "/pets", "risk_area": "injection"},
		{"method": "CONNECT", "path": "/pets", "risk_area": "injection", "outcome": "skipped"},
		{"method": "GET", "path": "pets", "risk_area": "injection", "outcome": "skipped"},
		{"method": "GET", "path": "/pets", "risk_area": "not-a-class", "outcome": "skipped"},
		{"method": "GET", "path": "/pets", "risk_area": "injection", "outcome": "not-a-state"},
		{"method": "", "path": "/pets", "risk_area": "injection", "outcome": "skipped"},
	} {
		expectToolError(t, server, ctx, builtin.ToolRecordAPIOperationTest, args, "")
	}

	// Listing and coverage reject invalid filters/inventory ids.
	expectToolError(t, server, ctx, builtin.ToolListAPIOperations, map[string]interface{}{"coverage_state": "bogus"}, "invalid coverage_state")
	expectToolError(t, server, ctx, builtin.ToolListAPIOperations, map[string]interface{}{"limit": 0}, "positive integer")
	expectToolError(t, server, ctx, builtin.ToolListAPIOperations, map[string]interface{}{"limit": "two"}, "must be an integer")
	expectToolError(t, server, ctx, builtin.ToolListAPIOperations, map[string]interface{}{"auth_required": "yes"}, "must be a boolean")
	expectToolError(t, server, ctx, builtin.ToolListAPIOperations, map[string]interface{}{"inventory_id": "missing"}, "not found")
	expectToolError(t, server, ctx, builtin.ToolGetAPICoverage, map[string]interface{}{"inventory_id": "missing"}, "not found")

	// A project with no inventory gets an explanatory empty result rather than
	// an error.
	emptyProj, err := db.CreateProject(&database.Project{Name: "Empty"})
	if err != nil {
		t.Fatal(err)
	}
	emptyConv, err := db.CreateConversation("empty", database.ConversationCreateMeta{ProjectID: emptyProj.ID})
	if err != nil {
		t.Fatal(err)
	}
	emptyCtx := mcp.WithMCPConversationID(context.Background(), emptyConv.ID)
	emptyList := callJSONTool(t, server, emptyCtx, builtin.ToolListAPIOperations, map[string]interface{}{})
	if emptyList["matched"].(float64) != 0 || !strings.Contains(fmt.Sprint(emptyList["note"]), "No API specification inventory") {
		t.Fatalf("empty project list = %+v", emptyList)
	}
	emptyCoverage := callJSONTool(t, server, emptyCtx, builtin.ToolGetAPICoverage, map[string]interface{}{})
	if emptyCoverage["inventory_count"].(float64) != 0 || !strings.Contains(fmt.Sprint(emptyCoverage["note"]), "No API specification inventory") {
		t.Fatalf("empty project coverage = %+v", emptyCoverage)
	}
	expectToolError(t, server, emptyCtx, builtin.ToolRecordAPIOperationTest, map[string]interface{}{
		"method": "GET", "path": "/x", "risk_area": "injection", "outcome": "skipped",
	}, "no API specification inventory")

	// Every tool refuses an unbound conversation and a conversation that is not
	// bound to a project.
	unbound, err := db.CreateConversation("unbound", database.ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	unboundCtx := mcp.WithMCPConversationID(context.Background(), unbound.ID)
	for _, name := range []string{
		builtin.ToolIngestAPISpec, builtin.ToolListAPIOperations,
		builtin.ToolRecordAPIOperationTest, builtin.ToolGetAPICoverage,
	} {
		expectToolError(t, server, context.Background(), name, map[string]interface{}{"path": "api.yaml"}, "")
		expectToolError(t, server, unboundCtx, name, map[string]interface{}{"path": "api.yaml"}, "not bound to a project")
	}
}

func TestAPITestingAuthorizationRequiresProjectPermissions(t *testing.T) {
	server, _, db, _, conv, _ := newAPITestingEnv(t, true, nil)
	if !server.ToolExists(builtin.ToolIngestAPISpec) {
		t.Fatal("authorization test expected enabled api testing tools")
	}
	user, err := db.CreateRBACUser("api-user", "API User", "hash", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	authorize := mcpToolAuthorizer(db)
	ctxBase := mcp.WithMCPConversationID(context.Background(), conv.ID)

	readOnly := authctx.NewPrincipal(user.ID, user.Username, database.RBACScopeAll, map[string]bool{"project:read": true})
	readCtx := authctx.WithPrincipal(ctxBase, readOnly)
	if err := authorize(readCtx, builtin.ToolListAPIOperations, nil); err != nil {
		t.Fatalf("project:read should authorize list_api_operations: %v", err)
	}
	if err := authorize(readCtx, builtin.ToolGetAPICoverage, nil); err != nil {
		t.Fatalf("project:read should authorize get_api_coverage: %v", err)
	}
	if err := authorize(readCtx, builtin.ToolIngestAPISpec, nil); err == nil {
		t.Fatal("ingest_api_spec was allowed without project:write")
	}
	if err := authorize(readCtx, builtin.ToolRecordAPIOperationTest, nil); err == nil {
		t.Fatal("record_api_operation_test was allowed without project:write")
	}

	writer := authctx.NewPrincipal(user.ID, user.Username, database.RBACScopeAll, map[string]bool{"project:write": true})
	writeCtx := authctx.WithPrincipal(ctxBase, writer)
	if err := authorize(writeCtx, builtin.ToolIngestAPISpec, nil); err != nil {
		t.Fatalf("project:write should authorize ingest_api_spec: %v", err)
	}
	if err := authorize(writeCtx, builtin.ToolRecordAPIOperationTest, nil); err != nil {
		t.Fatalf("project:write should authorize record_api_operation_test: %v", err)
	}
	if err := authorize(writeCtx, builtin.ToolListAPIOperations, nil); err == nil {
		t.Fatal("list_api_operations was allowed without project:read")
	}
	if err := authorize(writeCtx, builtin.ToolGetAPICoverage, nil); err == nil {
		t.Fatal("get_api_coverage was allowed without project:read")
	}

	unbound, err := db.CreateConversation("unbound", database.ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	unboundCtx := authctx.WithPrincipal(mcp.WithMCPConversationID(context.Background(), unbound.ID), writer)
	for _, name := range []string{
		builtin.ToolIngestAPISpec, builtin.ToolListAPIOperations,
		builtin.ToolRecordAPIOperationTest, builtin.ToolGetAPICoverage,
	} {
		if err := authorize(unboundCtx, name, nil); err == nil {
			t.Fatalf("unbound conversation was allowed to call %s", name)
		}
	}
}
