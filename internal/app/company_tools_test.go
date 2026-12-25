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

	"go.uber.org/zap"
)

func TestCompanyMCPToolAuthorizationPolicy(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "company-mcp-authz.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	user, err := db.CreateRBACUser("company-mcp-user", "Company MCP", "hash", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	accessible, err := db.CreateCompany(&database.Company{Name: "Accessible Co"})
	if err != nil {
		t.Fatal(err)
	}
	hidden, err := db.CreateCompany(&database.Company{Name: "Hidden Co"})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetResourceOwner("company", accessible.ID, user.ID); err != nil {
		t.Fatal(err)
	}
	if err := db.AssignResourceToUser(user.ID, "company", accessible.ID); err != nil {
		t.Fatal(err)
	}
	if err := db.SetResourceOwner("company", hidden.ID, "someone-else"); err != nil {
		t.Fatal(err)
	}

	authorize := mcpToolAuthorizer(db)
	allPerms := map[string]bool{"company:read": true, "asset:read": true, "project:read": true, "vulnerability:read": true}
	ctxWith := func(perms map[string]bool) context.Context {
		principal := authctx.NewPrincipal(user.ID, user.Username, database.RBACScopeAssigned, perms)
		return authctx.WithPrincipal(context.Background(), principal)
	}
	full := ctxWith(allPerms)
	noCompany := ctxWith(map[string]bool{"asset:read": true})
	noAsset := ctxWith(map[string]bool{"company:read": true})

	if got := builtin.GetAllBuiltinTools(); !containsBuiltinTool(got, builtin.ToolListCompanies) || !containsBuiltinTool(got, builtin.ToolGetCompany) ||
		!containsBuiltinTool(got, builtin.ToolGetCompanyOverview) || !containsBuiltinTool(got, builtin.ToolQueryCompanyAssets) {
		t.Fatalf("company tools missing from builtin list")
	}
	for _, name := range []string{builtin.ToolListCompanies, builtin.ToolGetCompany, builtin.ToolGetCompanyOverview, builtin.ToolQueryCompanyAssets} {
		if !builtin.IsBuiltinTool(name) {
			t.Fatalf("%s is not reported as builtin", name)
		}
	}

	if err := authorize(full, builtin.ToolListCompanies, map[string]interface{}{}); err != nil {
		t.Fatalf("list_companies denied with company:read: %v", err)
	}
	if err := authorize(noCompany, builtin.ToolListCompanies, map[string]interface{}{}); err == nil {
		t.Fatal("list_companies allowed without company:read")
	}
	if err := authorize(full, builtin.ToolGetCompany, map[string]interface{}{"company_id": accessible.ID}); err != nil {
		t.Fatalf("get_company denied accessible: %v", err)
	}
	if err := authorize(full, builtin.ToolGetCompany, map[string]interface{}{"company_id": hidden.ID}); err == nil {
		t.Fatal("get_company allowed inaccessible company")
	}
	if err := authorize(full, builtin.ToolGetCompany, map[string]interface{}{}); err == nil {
		t.Fatal("get_company allowed missing company_id")
	}
	if err := authorize(noCompany, builtin.ToolGetCompanyOverview, map[string]interface{}{"company_id": accessible.ID}); err == nil {
		t.Fatal("get_company_overview allowed without company:read")
	}
	if err := authorize(full, builtin.ToolGetCompanyOverview, map[string]interface{}{"company_id": accessible.ID}); err != nil {
		t.Fatalf("get_company_overview denied accessible: %v", err)
	}
	if err := authorize(full, builtin.ToolGetCompanyOverview, map[string]interface{}{"company_id": hidden.ID}); err == nil {
		t.Fatal("get_company_overview allowed inaccessible company")
	}
	if err := authorize(full, builtin.ToolQueryCompanyAssets, map[string]interface{}{"company_id": accessible.ID}); err != nil {
		t.Fatalf("query_company_assets denied with both permissions: %v", err)
	}
	if err := authorize(noAsset, builtin.ToolQueryCompanyAssets, map[string]interface{}{"company_id": accessible.ID}); err == nil {
		t.Fatal("query_company_assets allowed without asset:read")
	}
	if err := authorize(noCompany, builtin.ToolQueryCompanyAssets, map[string]interface{}{"company_id": accessible.ID}); err == nil {
		t.Fatal("query_company_assets allowed without company:read")
	}
	if err := authorize(full, builtin.ToolQueryCompanyAssets, map[string]interface{}{"company_id": hidden.ID}); err == nil {
		t.Fatal("query_company_assets allowed inaccessible company")
	}
}

func containsBuiltinTool(values []string, want string) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}

func TestCompanyMCPToolsAggregateAndRespectConversationProjectBoundary(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "company-mcp-tools.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	user, err := db.CreateRBACUser("company-tool-user", "Company Tool User", "hash", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	company, err := db.CreateCompany(&database.Company{Name: "Holding Co"})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetResourceOwner("company", company.ID, user.ID); err != nil {
		t.Fatal(err)
	}
	if err := db.AssignResourceToUser(user.ID, "company", company.ID); err != nil {
		t.Fatal(err)
	}
	projectA, err := db.CreateProject(&database.Project{Name: "Project A"})
	if err != nil {
		t.Fatal(err)
	}
	projectB, err := db.CreateProject(&database.Project{Name: "Project B"})
	if err != nil {
		t.Fatal(err)
	}
	projectOutside, err := db.CreateProject(&database.Project{Name: "Outside"})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []*database.Project{projectA, projectB} {
		if _, err := db.AttachProjectToCompany(company.ID, p.ID); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []*database.Project{projectA, projectB, projectOutside} {
		if err := db.SetResourceOwner("project", p.ID, user.ID); err != nil {
			t.Fatal(err)
		}
		if err := db.AssignResourceToUser(user.ID, "project", p.ID); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.UpsertAssets([]*database.Asset{
		{ProjectID: projectA.ID, Host: "a.example.test", Port: 443},
		{ProjectID: projectB.ID, Host: "b.example.test", Port: 443},
		{ProjectID: projectOutside.ID, Host: "outside.example.test", Port: 443},
	}, user.ID); err != nil {
		t.Fatal(err)
	}
	boundConv, err := db.CreateConversation("bound company conversation", database.ConversationCreateMeta{ProjectID: projectA.ID})
	if err != nil {
		t.Fatal(err)
	}
	unboundConv, err := db.CreateConversation("unbound company conversation", database.ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}

	principal := authctx.NewPrincipal(user.ID, user.Username, database.RBACScopeAssigned, map[string]bool{
		"company:read": true, "asset:read": true, "project:read": true, "vulnerability:read": true,
	})
	ctx := authctx.WithPrincipal(context.Background(), principal)
	server := mcp.NewServer(zap.NewNop())
	server.SetToolAuthorizer(mcpToolAuthorizer(db))
	registerCompanyTools(server, db, zap.NewNop())

	// list_companies and get_company expose only accessible metadata, with the
	// accessible project count (not the raw attachment count).
	result, _, err := server.CallTool(ctx, builtin.ToolListCompanies, map[string]interface{}{"search": "holding"})
	text := toolResultText(result)
	if err != nil || result == nil || result.IsError || !strings.Contains(text, company.ID) || !strings.Contains(text, `"project_count": 2`) {
		t.Fatalf("list_companies result=%q err=%v", text, err)
	}
	result, _, err = server.CallTool(ctx, builtin.ToolGetCompany, map[string]interface{}{"company_id": company.ID})
	text = toolResultText(result)
	if err != nil || result == nil || result.IsError || !strings.Contains(text, "Holding Co") || !strings.Contains(text, `"project_count": 2`) {
		t.Fatalf("get_company result=%q err=%v", text, err)
	}

	// Unbound conversation sees the full company aggregate.
	result, _, err = server.CallTool(ctx, builtin.ToolGetCompanyOverview, map[string]interface{}{"company_id": company.ID})
	text = toolResultText(result)
	if err != nil || result == nil || result.IsError {
		t.Fatalf("get_company_overview result=%q err=%v", text, err)
	}
	for _, want := range []string{`"project_count": 2`, `"asset_count": 2`, projectA.ID, projectB.ID} {
		if !strings.Contains(text, want) {
			t.Fatalf("overview missing %q: %s", want, text)
		}
	}
	if strings.Contains(text, projectOutside.ID) {
		t.Fatalf("overview included unattached project: %s", text)
	}

	// Project-bound conversation sees only that project's aggregate.
	boundCtx := mcp.WithMCPConversationID(ctx, boundConv.ID)
	result, _, err = server.CallTool(boundCtx, builtin.ToolGetCompanyOverview, map[string]interface{}{"company_id": company.ID})
	text = toolResultText(result)
	if err != nil || result == nil || result.IsError || !strings.Contains(text, `"project_count": 1`) || !strings.Contains(text, `"asset_count": 1`) ||
		!strings.Contains(text, projectA.ID) || strings.Contains(text, projectB.ID) {
		t.Fatalf("bound overview escaped project boundary: %q err=%v", text, err)
	}

	// query_company_assets is limited to company projects and the caller's
	// project-bound conversation, and an explicit project_id cannot override it.
	result, _, err = server.CallTool(ctx, builtin.ToolQueryCompanyAssets, map[string]interface{}{"company_id": company.ID})
	text = toolResultText(result)
	if err != nil || result == nil || result.IsError || !strings.Contains(text, "a.example.test") || !strings.Contains(text, "b.example.test") || strings.Contains(text, "outside.example.test") {
		t.Fatalf("query_company_assets unbound result=%q err=%v", text, err)
	}
	result, _, err = server.CallTool(boundCtx, builtin.ToolQueryCompanyAssets, map[string]interface{}{"company_id": company.ID})
	text = toolResultText(result)
	if err != nil || result == nil || result.IsError || !strings.Contains(text, "a.example.test") || strings.Contains(text, "b.example.test") || strings.Contains(text, "outside.example.test") {
		t.Fatalf("query_company_assets bound result=%q err=%v", text, err)
	}
	result, _, err = server.CallTool(mcp.WithMCPConversationID(ctx, boundConv.ID), builtin.ToolQueryCompanyAssets, map[string]interface{}{"company_id": company.ID, "project_id": projectB.ID})
	text = toolResultText(result)
	if err != nil || result == nil || result.IsError || !strings.Contains(text, "a.example.test") || strings.Contains(text, "b.example.test") {
		t.Fatalf("query_company_assets explicit project override=%q err=%v", text, err)
	}

	// An unbound conversation retains all-accessible-assets behavior inside the
	// company boundary.
	result, _, err = server.CallTool(mcp.WithMCPConversationID(ctx, unboundConv.ID), builtin.ToolQueryCompanyAssets, map[string]interface{}{"company_id": company.ID})
	text = toolResultText(result)
	if err != nil || result == nil || result.IsError || !strings.Contains(text, "a.example.test") || !strings.Contains(text, "b.example.test") || strings.Contains(text, "outside.example.test") {
		t.Fatalf("query_company_assets unbound conversation=%q err=%v", text, err)
	}

	// Missing company:read blocks the tool through the authorizer as well.
	noPermCtx := authctx.WithPrincipal(context.Background(), authctx.NewPrincipal(user.ID, user.Username, database.RBACScopeAssigned, map[string]bool{"asset:read": true}))
	result, _, err = server.CallTool(noPermCtx, builtin.ToolGetCompany, map[string]interface{}{"company_id": company.ID})
	if err == nil && (result == nil || !result.IsError) {
		t.Fatalf("get_company without company:read was allowed: result=%#v", result)
	}
}
