package database

import (
	"path/filepath"
	"testing"

	"go.uber.org/zap"
)

func openCompanyTestDB(t *testing.T) *DB {
	t.Helper()
	db, err := NewDB(filepath.Join(t.TempDir(), "company.db"), zap.NewNop())
	if err != nil {
		t.Fatalf("NewDB: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestCompanyCRUDAndProjectMembership(t *testing.T) {
	db := openCompanyTestDB(t)

	if _, err := db.CreateCompany(&Company{Name: "  "}); err == nil {
		t.Fatal("empty company name accepted")
	}
	if _, err := db.CreateCompany(&Company{Name: "Widgets", Slug: "Bad Slug!"}); err == nil {
		t.Fatal("invalid company slug accepted")
	}
	derived, err := db.CreateCompany(&Company{Name: "Acme Security Labs"})
	if err != nil {
		t.Fatalf("CreateCompany derived slug: %v", err)
	}
	if derived.Slug != "acme-security-labs" {
		t.Fatalf("derived slug = %q, want acme-security-labs", derived.Slug)
	}
	if _, err := db.CreateCompany(&Company{Name: "Other", Slug: derived.Slug}); err == nil {
		t.Fatal("duplicate company slug accepted")
	}

	bySlug, err := db.GetCompanyBySlug("ACME-SECURITY-LABS")
	if err != nil || bySlug.ID != derived.ID {
		t.Fatalf("GetCompanyBySlug = %+v, %v", bySlug, err)
	}

	p1, err := db.CreateProject(&Project{Name: "Portal"})
	if err != nil {
		t.Fatal(err)
	}
	p2, err := db.CreateProject(&Project{Name: "API"})
	if err != nil {
		t.Fatal(err)
	}
	other, err := db.CreateCompany(&Company{Name: "Other Corp", Slug: "other-corp"})
	if err != nil {
		t.Fatal(err)
	}

	attached, err := db.AttachProjectToCompany(derived.ID, p1.ID)
	if err != nil || !attached {
		t.Fatalf("first attach = %v, %v", attached, err)
	}
	attached, err = db.AttachProjectToCompany(derived.ID, p1.ID)
	if err != nil || attached {
		t.Fatalf("idempotent attach = %v, %v", attached, err)
	}
	if _, err := db.AttachProjectToCompany(other.ID, p1.ID); err == nil {
		t.Fatal("project attached to a second company")
	}
	attached, err = db.AttachProjectToCompany(derived.ID, p2.ID)
	if err != nil || !attached {
		t.Fatalf("second project attach = %v, %v", attached, err)
	}
	ids, err := db.ListCompanyProjectIDs(derived.ID)
	if err != nil || len(ids) != 2 {
		t.Fatalf("ListCompanyProjectIDs = %v, %v", ids, err)
	}
	companyFor, err := db.CompanyForProject(p1.ID)
	if err != nil || companyFor != derived.ID {
		t.Fatalf("CompanyForProject = %q, %v", companyFor, err)
	}

	detached, err := db.DetachProjectFromCompany(derived.ID, p1.ID)
	if err != nil || !detached {
		t.Fatalf("detach = %v, %v", detached, err)
	}
	detached, err = db.DetachProjectFromCompany(derived.ID, p1.ID)
	if err != nil || detached {
		t.Fatalf("idempotent detach = %v, %v", detached, err)
	}
	if _, err := db.GetProject(p1.ID); err != nil {
		t.Fatalf("detached project was deleted: %v", err)
	}

	// Deleting a company detaches projects but keeps them intact.
	if err := db.DeleteCompany(derived.ID); err != nil {
		t.Fatalf("DeleteCompany: %v", err)
	}
	if _, err := db.GetProject(p2.ID); err != nil {
		t.Fatalf("project deleted with company: %v", err)
	}
	if companyFor, err := db.CompanyForProject(p2.ID); err != nil || companyFor != "" {
		t.Fatalf("project membership survived company deletion: %q, %v", companyFor, err)
	}
}

func TestCompanyAggregationRespectsIndependentAccess(t *testing.T) {
	db := openCompanyTestDB(t)
	u1, err := db.CreateRBACUser("company-u1", "Company U1", "hash", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	u2, err := db.CreateRBACUser("company-u2", "Company U2", "hash", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	u3, err := db.CreateRBACUser("company-u3", "Company U3", "hash", true, nil)
	if err != nil {
		t.Fatal(err)
	}

	company, err := db.CreateCompany(&Company{Name: "Holding", Slug: "holding"})
	if err != nil {
		t.Fatal(err)
	}
	hiddenCompany, err := db.CreateCompany(&Company{Name: "Hidden", Slug: "hidden"})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetResourceOwner("company", company.ID, u1.ID); err != nil {
		t.Fatal(err)
	}
	if err := db.AssignResourceToUser(u1.ID, "company", company.ID); err != nil {
		t.Fatal(err)
	}
	if err := db.SetResourceOwner("company", hiddenCompany.ID, u2.ID); err != nil {
		t.Fatal(err)
	}
	if err := db.AssignResourceToUser(u2.ID, "company", hiddenCompany.ID); err != nil {
		t.Fatal(err)
	}

	visibleProject, err := db.CreateProject(&Project{Name: "Visible"})
	if err != nil {
		t.Fatal(err)
	}
	hiddenProject, err := db.CreateProject(&Project{Name: "Hidden Project"})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetResourceOwner("project", visibleProject.ID, u1.ID); err != nil {
		t.Fatal(err)
	}
	if err := db.AssignResourceToUser(u1.ID, "project", visibleProject.ID); err != nil {
		t.Fatal(err)
	}
	if err := db.SetResourceOwner("project", hiddenProject.ID, u2.ID); err != nil {
		t.Fatal(err)
	}
	if err := db.AssignResourceToUser(u2.ID, "project", hiddenProject.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.AttachProjectToCompany(company.ID, visibleProject.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.AttachProjectToCompany(company.ID, hiddenProject.ID); err != nil {
		t.Fatal(err)
	}

	// Company list access is company-scoped and ignores another company.
	u1Companies, err := db.ListCompaniesForAccess("", 50, 0, u1.ID, RBACScopeAssigned)
	if err != nil || len(u1Companies) != 1 || u1Companies[0].ID != company.ID {
		t.Fatalf("u1 companies = %+v, %v", u1Companies, err)
	}
	u3Companies, err := db.ListCompaniesForAccess("", 50, 0, u3.ID, RBACScopeAssigned)
	if err != nil || len(u3Companies) != 0 {
		t.Fatalf("unassigned u3 companies = %+v, %v", u3Companies, err)
	}
	if count, err := db.CountCompaniesForAccess("holding", u1.ID, RBACScopeAssigned); err != nil || count != 1 {
		t.Fatalf("search count = %d, %v", count, err)
	}

	projectAccess := RBACListAccess{UserID: u1.ID, Scope: RBACScopeAssigned}
	projects, err := db.ListCompanyProjectsForAccess(company.ID, "", "", 50, 0, projectAccess)
	if err != nil || len(projects) != 1 || projects[0].ID != visibleProject.ID {
		t.Fatalf("u1 company projects = %+v, %v", projects, err)
	}
	if count, err := db.CountCompanyProjectsForAccess(company.ID, "", "", projectAccess); err != nil || count != 1 {
		t.Fatalf("u1 company project count = %d, %v", count, err)
	}
	// Company assignment alone does not grant project access.
	if db.UserCanAccessResource(u1.ID, RBACScopeAssigned, "project", hiddenProject.ID) {
		t.Fatal("company membership widened project access")
	}
	if db.UserCanAccessResource(u3.ID, RBACScopeAssigned, "project", visibleProject.ID) {
		t.Fatal("unrelated user can access project through company")
	}

	// Assets and vulnerabilities in the hidden project must not leak through
	// the company-scoped filters.
	visibleAsset := &Asset{ProjectID: visibleProject.ID, Host: "visible.example.test", Port: 443}
	hiddenAsset := &Asset{ProjectID: hiddenProject.ID, Host: "hidden.example.test", Port: 443}
	if _, err := db.UpsertAssets([]*Asset{visibleAsset}, u1.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.UpsertAssets([]*Asset{hiddenAsset}, u2.ID); err != nil {
		t.Fatal(err)
	}
	assetAccess := RBACListAccess{UserID: u1.ID, Scope: RBACScopeAssigned}
	assets, total, err := db.ListAssets(50, 0, AssetListFilter{CompanyID: company.ID}, assetAccess)
	if err != nil || total != 1 || len(assets) != 1 || assets[0].ID != visibleAsset.ID {
		t.Fatalf("u1 company assets = %+v total=%d, %v", assets, total, err)
	}

	visibleVuln, err := db.CreateVulnerability(&Vulnerability{
		Title: "Visible finding", Severity: "high", ProjectID: visibleProject.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetResourceOwner("vulnerability", visibleVuln.ID, u1.ID); err != nil {
		t.Fatal(err)
	}
	if err := db.AssignResourceToUser(u1.ID, "vulnerability", visibleVuln.ID); err != nil {
		t.Fatal(err)
	}
	hiddenVuln, err := db.CreateVulnerability(&Vulnerability{
		Title: "Hidden finding", Severity: "critical", ProjectID: hiddenProject.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetResourceOwner("vulnerability", hiddenVuln.ID, u2.ID); err != nil {
		t.Fatal(err)
	}
	if err := db.AssignResourceToUser(u2.ID, "vulnerability", hiddenVuln.ID); err != nil {
		t.Fatal(err)
	}
	vulnAccess := RBACListAccess{UserID: u1.ID, Scope: RBACScopeAssigned}
	vulns, err := db.ListVulnerabilitiesForAccess(50, 0, VulnerabilityListFilter{CompanyID: company.ID}, vulnAccess)
	if err != nil || len(vulns) != 1 || vulns[0].ID != visibleVuln.ID {
		t.Fatalf("u1 company vulnerabilities = %+v, %v", vulns, err)
	}
	if count, err := db.CountVulnerabilitiesForAccess(VulnerabilityListFilter{CompanyID: company.ID}, vulnAccess); err != nil || count != 1 {
		t.Fatalf("u1 company vulnerability count = %d, %v", count, err)
	}

	// Overview aggregates only resources the caller can independently access.
	overview, err := db.GetCompanyOverviewForAccess(company.ID, CompanyOverviewAccess{
		IncludeProjects:        true,
		IncludeAssets:          true,
		IncludeVulnerabilities: true,
		ProjectAccess:          projectAccess,
		AssetAccess:            assetAccess,
		VulnerabilityAccess:    vulnAccess,
	}, 20)
	if err != nil {
		t.Fatal(err)
	}
	if overview.ProjectCount != 1 || overview.AssetCount != 1 || overview.VulnerabilityCount != 1 {
		t.Fatalf("overview counts = projects %d assets %d vulns %d", overview.ProjectCount, overview.AssetCount, overview.VulnerabilityCount)
	}
	if overview.Company.ProjectCount != 1 {
		t.Fatalf("overview company project count = %d, want 1", overview.Company.ProjectCount)
	}
	if overview.VulnerabilitiesBySeverity["high"] != 1 || overview.VulnerabilitiesBySeverity["critical"] != 0 {
		t.Fatalf("severity summary leaked: %+v", overview.VulnerabilitiesBySeverity)
	}
	if len(overview.Projects) != 1 || overview.Projects[0].ID != visibleProject.ID {
		t.Fatalf("overview projects = %+v", overview.Projects)
	}

	// A missing permission disables that resource type rather than querying it
	// with an empty (unrestricted) access.
	disabled, err := db.GetCompanyOverviewForAccess(company.ID, CompanyOverviewAccess{
		IncludeProjects:        true,
		ProjectAccess:          projectAccess,
		IncludeAssets:          false,
		IncludeVulnerabilities: false,
	}, 20)
	if err != nil {
		t.Fatal(err)
	}
	if disabled.ProjectCount != 1 || disabled.AssetCount != 0 || disabled.VulnerabilityCount != 0 {
		t.Fatalf("disabled overview = projects %d assets %d vulns %d", disabled.ProjectCount, disabled.AssetCount, disabled.VulnerabilityCount)
	}

	// Empty user/assigned access must fail closed, not mean unrestricted.
	denied, err := db.GetCompanyOverviewForAccess(company.ID, CompanyOverviewAccess{
		IncludeProjects: true,
		ProjectAccess:   RBACListAccess{Scope: RBACScopeAssigned},
		IncludeAssets:   true,
		AssetAccess:     RBACListAccess{Scope: RBACScopeOwn},
	}, 20)
	if err != nil {
		t.Fatal(err)
	}
	if denied.ProjectCount != 0 || denied.AssetCount != 0 || len(denied.Projects) != 0 {
		t.Fatalf("empty access leaked data: %+v", denied)
	}

	// Project restriction narrows the whole overview (conversation boundary).
	restricted, err := db.GetCompanyOverviewForAccess(company.ID, CompanyOverviewAccess{
		IncludeProjects:        true,
		IncludeAssets:          true,
		IncludeVulnerabilities: true,
		ProjectAccess:          RBACListAccess{Scope: RBACScopeAll},
		AssetAccess:            RBACListAccess{Scope: RBACScopeAll},
		VulnerabilityAccess:    RBACListAccess{Scope: RBACScopeAll},
		ProjectID:              hiddenProject.ID,
	}, 20)
	if err != nil {
		t.Fatal(err)
	}
	if restricted.ProjectCount != 1 || len(restricted.Projects) != 1 || restricted.Projects[0].ID != hiddenProject.ID {
		t.Fatalf("restricted projects = %+v", restricted.Projects)
	}
	if restricted.AssetCount != 1 || restricted.VulnerabilityCount != 1 {
		t.Fatalf("restricted counts assets=%d vulns=%d", restricted.AssetCount, restricted.VulnerabilityCount)
	}
}

func TestCompanyRBACResourceTypes(t *testing.T) {
	db := openCompanyTestDB(t)
	user, err := db.CreateRBACUser("company-picker", "Picker", "hash", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	first, err := db.CreateCompany(&Company{Name: "Alpha Corp", Slug: "alpha-corp"})
	if err != nil {
		t.Fatal(err)
	}
	second, err := db.CreateCompany(&Company{Name: "Beta Corp", Slug: "beta-corp"})
	if err != nil {
		t.Fatal(err)
	}

	options, err := db.ListAssignableRBACResourcesPage("company", "beta", 10, 0)
	if err != nil || len(options) != 1 || options[0].ID != second.ID {
		t.Fatalf("company picker = %+v, %v", options, err)
	}
	if total, err := db.CountAssignableRBACResources("company", ""); err != nil || total != 2 {
		t.Fatalf("company picker count = %d, %v", total, err)
	}
	if err := db.SetResourceOwner("company", first.ID, user.ID); err != nil {
		t.Fatal(err)
	}
	if owner := db.GetResourceOwner("company", first.ID); owner != user.ID {
		t.Fatalf("company owner = %q, want %q", owner, user.ID)
	}
	if !db.UserCanAccessResource(user.ID, RBACScopeOwn, "company", first.ID) {
		t.Fatal("company owner cannot access own company")
	}
	if db.UserCanAccessResource(user.ID, RBACScopeOwn, "company", second.ID) {
		t.Fatal("user can access unowned company")
	}

	created, detected, err := db.AssignResourcesToUserAuto(user.ID, []string{second.ID})
	if err != nil || created != 1 || detected[second.ID] != "company" {
		t.Fatalf("AssignResourcesToUserAuto = %d %v %v", created, detected, err)
	}
	if !db.UserCanAccessResource(user.ID, RBACScopeAssigned, "company", second.ID) {
		t.Fatal("assigning company did not grant company access")
	}
}
