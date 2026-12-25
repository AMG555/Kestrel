package app

import (
	"context"
	"fmt"
	"strings"

	"go.uber.org/zap"

	"kestrel/internal/authctx"
	"kestrel/internal/database"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"
)

// registerCompanyTools registers read-only company hierarchy tools. Company
// membership never widens project or asset access: every aggregate is filtered
// through the caller's own permissions and, inside a project-bound
// conversation, restricted to that conversation's project.
func registerCompanyTools(server *mcp.Server, db *database.DB, logger *zap.Logger) {
	if server == nil || db == nil {
		return
	}

	server.RegisterTool(mcp.Tool{
		Name:             builtin.ToolListCompanies,
		ShortDescription: "List accessible companies",
		Description:      "List companies the current user can access, with the count of attached projects the caller can independently read. Company assignment never grants project access.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"search": map[string]interface{}{"type": "string", "description": "filter by company name, slug, description or ID"},
				"limit":  map[string]interface{}{"type": "integer", "minimum": 1, "maximum": 100},
			},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		access, ok := companyAccessFromToolContext(ctx, "company:read")
		if !ok {
			return textResult("error: missing permission company:read", true), nil
		}
		principal, _ := authctx.PrincipalFromContext(ctx)
		search := strings.TrimSpace(strArg(args, "search"))
		limit := intArg(args, "limit", 20)
		if limit < 1 {
			limit = 1
		}
		if limit > 100 {
			limit = 100
		}
		total, err := db.CountCompaniesForAccess(search, access.UserID, access.Scope)
		if err != nil {
			logger.Error("list companies tool count failed", zap.Error(err))
			return textResult("error: "+err.Error(), true), nil
		}
		companies, err := db.ListCompaniesForAccess(search, limit, 0, access.UserID, access.Scope)
		if err != nil {
			logger.Error("list companies tool failed", zap.Error(err))
			return textResult("error: "+err.Error(), true), nil
		}
		fillCompanyToolProjectCounts(db, companies, principal)
		return assetJSONResult(map[string]interface{}{
			"companies": companies,
			"total":     total,
			"limit":     limit,
		})
	})

	server.RegisterTool(mcp.Tool{
		Name:             builtin.ToolGetCompany,
		ShortDescription: "Get company details",
		Description:      "Retrieve one accessible company's metadata with the count of attached projects the caller can independently read.",
		InputSchema: map[string]interface{}{
			"type":       "object",
			"properties": map[string]interface{}{"company_id": map[string]interface{}{"type": "string", "description": "company ID"}},
			"required":   []string{"company_id"},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		company, principal, err := companyToolTarget(db, ctx, strArg(args, "company_id"))
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		fillCompanyToolProjectCounts(db, []*database.Company{company}, principal)
		return assetJSONResult(company)
	})

	server.RegisterTool(mcp.Tool{
		Name:             builtin.ToolGetCompanyOverview,
		ShortDescription: "Get company overview",
		Description:      "Aggregate a company's accessible projects, assets and vulnerabilities. Each resource type is included only when the caller holds its read permission and is filtered through the caller's own access scope; in a project-bound conversation results are restricted to that project.",
		InputSchema: map[string]interface{}{
			"type":       "object",
			"properties": map[string]interface{}{"company_id": map[string]interface{}{"type": "string", "description": "company ID"}},
			"required":   []string{"company_id"},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		company, principal, err := companyToolTarget(db, ctx, strArg(args, "company_id"))
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		boundProjectID, _, err := agentAssetProjectScope(db, ctx)
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		overviewAccess := database.CompanyOverviewAccess{ProjectID: boundProjectID}
		if access, ok := companyAccessFromPrincipal(principal, "project:read"); ok {
			overviewAccess.IncludeProjects = true
			overviewAccess.ProjectAccess = access
		}
		if access, ok := companyAccessFromPrincipal(principal, "asset:read"); ok {
			overviewAccess.IncludeAssets = true
			overviewAccess.AssetAccess = access
		}
		if access, ok := companyAccessFromPrincipal(principal, "vulnerability:read"); ok {
			overviewAccess.IncludeVulnerabilities = true
			overviewAccess.VulnerabilityAccess = access
		}
		overview, err := db.GetCompanyOverviewForAccess(company.ID, overviewAccess, 20)
		if err != nil {
			logger.Error("get company overview tool failed", zap.Error(err))
			return textResult("error: "+err.Error(), true), nil
		}
		return assetJSONResult(overview)
	})

	queryProperties := assetQuerySchema()["properties"].(map[string]interface{})
	queryProperties["company_id"] = map[string]interface{}{"type": "string", "description": "company ID whose attached projects are queried"}
	server.RegisterTool(mcp.Tool{
		Name:             builtin.ToolQueryCompanyAssets,
		ShortDescription: "Query assets across a company's projects",
		Description:      "Paginated asset query limited to projects attached to an accessible company and to assets the caller can independently read. Supports the same filters as query_assets. In a project-bound conversation results are restricted to that project.",
		InputSchema: map[string]interface{}{
			"type":       "object",
			"properties": queryProperties,
			"required":   []string{"company_id"},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		company, _, err := companyToolTarget(db, ctx, strArg(args, "company_id"))
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		assetAccess, ok := companyAccessFromToolContext(ctx, "asset:read")
		if !ok {
			return textResult("error: missing permission asset:read", true), nil
		}
		filter, page, pageSize, err := assetFilterFromToolArgs(args)
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		filter.CompanyID = company.ID
		projectID, projectScoped, err := agentAssetProjectScope(db, ctx)
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		if projectScoped {
			filter.ProjectID = projectID
		}
		items, total, err := db.ListAssets(pageSize, (page-1)*pageSize, filter, assetAccess)
		if err != nil {
			logger.Error("query company assets tool failed", zap.Error(err))
			return textResult("error: "+err.Error(), true), nil
		}
		totalPages := (total + pageSize - 1) / pageSize
		if totalPages < 1 {
			totalPages = 1
		}
		var b strings.Builder
		b.WriteString(fmt.Sprintf("Company asset query: page %d/%d, %d items on this page, %d total, page_size=%d\n", page, totalPages, len(items), total, pageSize))
		for _, asset := range items {
			b.WriteString(formatAssetListItem(asset))
			b.WriteByte('\n')
		}
		if page < totalPages {
			b.WriteString(fmt.Sprintf("Next page: keep the same filters and set page=%d.", page+1))
		}
		return textResult(b.String(), false), nil
	})
}

func companyAccessFromToolContext(ctx context.Context, permission string) (database.RBACListAccess, bool) {
	principal, ok := authctx.PrincipalFromContext(ctx)
	if !ok {
		return database.RBACListAccess{}, false
	}
	return companyAccessFromPrincipal(principal, permission)
}

func companyAccessFromPrincipal(principal authctx.Principal, permission string) (database.RBACListAccess, bool) {
	if !principal.HasPermission(permission) {
		return database.RBACListAccess{}, false
	}
	return database.RBACListAccess{UserID: principal.UserID, Scope: principal.ScopeFor(permission)}, true
}

func companyToolTarget(db *database.DB, ctx context.Context, companyID string) (*database.Company, authctx.Principal, error) {
	principal, ok := authctx.PrincipalFromContext(ctx)
	if !ok {
		return nil, authctx.Principal{}, fmt.Errorf("missing authenticated principal")
	}
	if !principal.HasPermission("company:read") {
		return nil, principal, fmt.Errorf("missing permission company:read")
	}
	companyID = strings.TrimSpace(companyID)
	if companyID == "" {
		return nil, principal, fmt.Errorf("company_id is required")
	}
	if !db.UserCanAccessResource(principal.UserID, principal.ScopeFor("company:read"), "company", companyID) {
		return nil, principal, fmt.Errorf("company not found or access denied")
	}
	company, err := db.GetCompany(companyID)
	if err != nil {
		return nil, principal, fmt.Errorf("company not found or access denied")
	}
	return company, principal, nil
}

func fillCompanyToolProjectCounts(db *database.DB, companies []*database.Company, principal authctx.Principal) {
	access, ok := companyAccessFromPrincipal(principal, "project:read")
	for _, company := range companies {
		if company == nil {
			continue
		}
		company.ProjectCount = 0
		if !ok {
			continue
		}
		if count, err := db.CountCompanyProjectsForAccess(company.ID, "", "", access); err == nil {
			company.ProjectCount = count
		}
	}
}
