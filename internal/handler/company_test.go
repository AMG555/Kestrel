package handler

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"kestrel/internal/audit"
	"kestrel/internal/config"
	"kestrel/internal/database"
	"kestrel/internal/inventoryconnector"
	"kestrel/internal/security"
)

type companyTestEnv struct {
	db      *database.DB
	handler *CompanyHandler
	audit   *audit.Service
}

func newCompanyTestEnv(t *testing.T, configure func(*CompanyHandler)) *companyTestEnv {
	t.Helper()
	gin.SetMode(gin.TestMode)
	db, err := database.NewDB(filepath.Join(t.TempDir(), "company-handler.db"), zap.NewNop())
	if err != nil {
		t.Fatalf("NewDB: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	h := NewCompanyHandler(db, zap.NewNop())
	auditSvc := audit.NewService(db, &config.Config{}, zap.NewNop())
	h.SetAudit(auditSvc)
	if configure != nil {
		configure(h)
	}
	return &companyTestEnv{db: db, handler: h, audit: auditSvc}
}

func companyTestSession(userID, scope string, permissions ...string) security.Session {
	perms := make(map[string]bool, len(permissions))
	for _, p := range permissions {
		perms[p] = true
	}
	return security.Session{
		UserID:      userID,
		Username:    userID,
		Permissions: perms,
		Scope:       scope,
	}
}

func (e *companyTestEnv) router(session security.Session) *gin.Engine {
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set(security.ContextSessionKey, session)
		c.Set(security.ContextUsernameKey, session.Username)
		c.Next()
	})
	h := e.handler
	router.GET("/api/companies", h.ListCompanies)
	router.POST("/api/companies", h.CreateCompany)
	router.GET("/api/companies/:id", h.GetCompany)
	router.PUT("/api/companies/:id", h.UpdateCompany)
	router.DELETE("/api/companies/:id", h.DeleteCompany)
	router.GET("/api/companies/:id/projects", h.ListCompanyProjects)
	router.POST("/api/companies/:id/projects", h.AttachProject)
	router.DELETE("/api/companies/:id/projects/:projectId", h.DetachProject)
	router.GET("/api/companies/:id/assets", h.ListCompanyAssets)
	router.GET("/api/companies/:id/vulnerabilities", h.ListCompanyVulnerabilities)
	router.GET("/api/companies/:id/overview", h.GetCompanyOverview)
	router.POST("/api/companies/:id/sync", h.SyncInventory)
	router.POST("/api/companies/:id/sync/connector/:connector", h.SyncInventoryConnector)
	return router
}

func (e *companyTestEnv) do(t *testing.T, session security.Session, method, path string, body interface{}) *httptest.ResponseRecorder {
	t.Helper()
	var reader *bytes.Reader
	switch v := body.(type) {
	case nil:
		reader = bytes.NewReader(nil)
	case string:
		reader = bytes.NewReader([]byte(v))
	case []byte:
		reader = bytes.NewReader(v)
	default:
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		reader = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, path, reader)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	w := httptest.NewRecorder()
	e.router(session).ServeHTTP(w, req)
	return w
}

func decodeCompanyBody(t *testing.T, w *httptest.ResponseRecorder) map[string]interface{} {
	t.Helper()
	var out map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode response %q: %v", w.Body.String(), err)
	}
	return out
}

func mustCreateCompanyHandlerUser(t *testing.T, db *database.DB, username string) string {
	t.Helper()
	user, err := db.CreateRBACUser(username, username, "hash", true, nil)
	if err != nil {
		t.Fatalf("create RBAC user %s: %v", username, err)
	}
	return user.ID
}

func mustCreateCompanyHandlerProject(t *testing.T, db *database.DB, name, ownerID string, assign bool) *database.Project {
	t.Helper()
	p, err := db.CreateProject(&database.Project{Name: name})
	if err != nil {
		t.Fatal(err)
	}
	if ownerID != "" {
		if err := db.SetResourceOwner("project", p.ID, ownerID); err != nil {
			t.Fatal(err)
		}
		if assign {
			if err := db.AssignResourceToUser(ownerID, "project", p.ID); err != nil {
				t.Fatal(err)
			}
		}
	}
	return p
}

func TestCompanyHandlerCRUDIsolationAndAggregation(t *testing.T) {
	env := newCompanyTestEnv(t, nil)
	userA := companyTestSession(mustCreateCompanyHandlerUser(t, env.db, "company-handler-a"), database.RBACScopeAssigned,
		"company:read", "company:write", "company:delete",
		"project:read", "project:write",
		"asset:read", "asset:write",
		"vulnerability:read", "vulnerability:write")
	userA.Username = "company-handler-a"
	userB := companyTestSession(mustCreateCompanyHandlerUser(t, env.db, "company-handler-b"), database.RBACScopeAssigned,
		"company:read", "company:write", "company:delete",
		"project:read", "project:write",
		"asset:read", "vulnerability:read")
	userB.Username = "company-handler-b"

	// Create and validate duplicate slug conflict.
	w := env.do(t, userA, http.MethodPost, "/api/companies", map[string]interface{}{"name": "Acme Holdings", "description": "initial"})
	if w.Code != http.StatusOK {
		t.Fatalf("create company status = %d: %s", w.Code, w.Body.String())
	}
	created := decodeCompanyBody(t, w)
	companyID, _ := created["id"].(string)
	if companyID == "" || created["slug"] != "acme-holdings" || created["project_count"].(float64) != 0 {
		t.Fatalf("unexpected created company: %+v", created)
	}
	if w := env.do(t, userA, http.MethodPost, "/api/companies", map[string]interface{}{"name": "Other", "slug": "acme-holdings"}); w.Code != http.StatusConflict {
		t.Fatalf("duplicate slug status = %d, want 409: %s", w.Code, w.Body.String())
	}
	if w := env.do(t, userA, http.MethodPut, "/api/companies/"+companyID, map[string]interface{}{"name": "Acme Holdings Updated", "description": "updated"}); w.Code != http.StatusOK {
		t.Fatalf("update status = %d: %s", w.Code, w.Body.String())
	}

	// userB is not assigned the company yet.
	if w := env.do(t, userB, http.MethodGet, "/api/companies", nil); w.Code != http.StatusOK {
		t.Fatalf("list as B status = %d", w.Code)
	} else if body := decodeCompanyBody(t, w); body["total"].(float64) != 0 {
		t.Fatalf("userB saw unassigned company: %+v", body)
	}
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/api/companies/" + companyID},
		{http.MethodPut, "/api/companies/" + companyID},
		{http.MethodDelete, "/api/companies/" + companyID},
		{http.MethodGet, "/api/companies/" + companyID + "/overview"},
	} {
		if w := env.do(t, userB, tc.method, tc.path, map[string]interface{}{"name": "hijack"}); w.Code != http.StatusForbidden {
			t.Fatalf("%s %s as unassigned B = %d, want 403: %s", tc.method, tc.path, w.Code, w.Body.String())
		}
	}

	// Attach two projects that userA owns/assigned. userB is assigned the
	// company but no projects: company membership must not widen project or
	// asset access.
	pVisible := mustCreateCompanyHandlerProject(t, env.db, "Visible Portal", userA.UserID, true)
	pHidden := mustCreateCompanyHandlerProject(t, env.db, "Hidden API", userA.UserID, true)
	if err := env.db.AssignResourceToUser(userB.UserID, "company", companyID); err != nil {
		t.Fatal(err)
	}
	// Attaching requires project:write independently of company:write.
	if w := env.do(t, userB, http.MethodPost, "/api/companies/"+companyID+"/projects", map[string]interface{}{"project_id": pVisible.ID}); w.Code != http.StatusForbidden {
		t.Fatalf("attach without project access status = %d, want 403: %s", w.Code, w.Body.String())
	}
	for _, p := range []*database.Project{pVisible, pHidden} {
		if w := env.do(t, userA, http.MethodPost, "/api/companies/"+companyID+"/projects", map[string]interface{}{"project_id": p.ID}); w.Code != http.StatusOK {
			t.Fatalf("attach %s status = %d: %s", p.Name, w.Code, w.Body.String())
		}
	}
	if w := env.do(t, userA, http.MethodPost, "/api/companies/"+companyID+"/projects", map[string]interface{}{"project_id": pVisible.ID}); w.Code != http.StatusOK {
		t.Fatalf("idempotent attach status = %d", w.Code)
	} else if body := decodeCompanyBody(t, w); body["attached"] != false {
		t.Fatalf("idempotent attach response = %+v", body)
	}

	// Create assets and vulnerabilities in both projects, owned by userA.
	if _, err := env.db.UpsertAssets([]*database.Asset{
		{ProjectID: pVisible.ID, Host: "visible.example.test", Port: 443},
		{ProjectID: pHidden.ID, Host: "hidden.example.test", Port: 443},
	}, userA.UserID); err != nil {
		t.Fatal(err)
	}
	for _, item := range []struct {
		title    string
		project  string
		severity string
	}{
		{"Visible finding", pVisible.ID, "high"},
		{"Hidden finding", pHidden.ID, "critical"},
	} {
		v, err := env.db.CreateVulnerability(&database.Vulnerability{Title: item.title, Severity: item.severity, ProjectID: item.project})
		if err != nil {
			t.Fatal(err)
		}
		if err := env.db.SetResourceOwner("vulnerability", v.ID, userA.UserID); err != nil {
			t.Fatal(err)
		}
		if err := env.db.AssignResourceToUser(userA.UserID, "vulnerability", v.ID); err != nil {
			t.Fatal(err)
		}
	}

	// userB has company:read plus company assignment, but no project access.
	if w := env.do(t, userB, http.MethodGet, "/api/companies/"+companyID, nil); w.Code != http.StatusOK {
		t.Fatalf("get company as B status = %d", w.Code)
	} else if body := decodeCompanyBody(t, w); body["project_count"].(float64) != 0 {
		t.Fatalf("company-assigned B saw project count: %+v", body)
	}
	if w := env.do(t, userB, http.MethodGet, "/api/companies", nil); w.Code != http.StatusOK {
		t.Fatalf("list as B status = %d", w.Code)
	} else {
		body := decodeCompanyBody(t, w)
		companies := body["companies"].([]interface{})
		if len(companies) != 1 || companies[0].(map[string]interface{})["project_count"].(float64) != 0 {
			t.Fatalf("list company counts leaked to B: %+v", body)
		}
	}
	if w := env.do(t, userB, http.MethodGet, "/api/companies/"+companyID+"/projects", nil); w.Code != http.StatusOK {
		t.Fatalf("list projects as B status = %d", w.Code)
	} else if body := decodeCompanyBody(t, w); body["total"].(float64) != 0 || len(body["projects"].([]interface{})) != 0 {
		t.Fatalf("B saw company projects: %+v", body)
	}
	if w := env.do(t, userB, http.MethodGet, "/api/companies/"+companyID+"/assets", nil); w.Code != http.StatusOK {
		t.Fatalf("list assets as B status = %d", w.Code)
	} else if body := decodeCompanyBody(t, w); body["total"].(float64) != 0 || len(body["assets"].([]interface{})) != 0 {
		t.Fatalf("B saw company assets: %+v", body)
	}
	if w := env.do(t, userB, http.MethodGet, "/api/companies/"+companyID+"/vulnerabilities", nil); w.Code != http.StatusOK {
		t.Fatalf("list vulns as B status = %d", w.Code)
	} else if body := decodeCompanyBody(t, w); body["total"].(float64) != 0 || len(body["vulnerabilities"].([]interface{})) != 0 {
		t.Fatalf("B saw company vulnerabilities: %+v", body)
	}
	if w := env.do(t, userB, http.MethodGet, "/api/companies/"+companyID+"/overview", nil); w.Code != http.StatusOK {
		t.Fatalf("overview as B status = %d", w.Code)
	} else {
		body := decodeCompanyBody(t, w)
		if body["project_count"].(float64) != 0 || body["asset_count"].(float64) != 0 || body["vulnerability_count"].(float64) != 0 {
			t.Fatalf("overview leaked data to company-only B: %+v", body)
		}
		if len(body["projects"].([]interface{})) != 0 {
			t.Fatalf("overview leaked projects to B: %+v", body)
		}
	}

	// Once userB is assigned exactly one project, every aggregate shows only
	// that project's resources.
	if err := env.db.AssignResourceToUser(userB.UserID, "project", pHidden.ID); err != nil {
		t.Fatal(err)
	}
	if w := env.do(t, userB, http.MethodGet, "/api/companies/"+companyID+"/overview", nil); w.Code != http.StatusOK {
		t.Fatalf("restricted overview status = %d", w.Code)
	} else {
		body := decodeCompanyBody(t, w)
		if body["project_count"].(float64) != 1 || body["asset_count"].(float64) != 1 || body["vulnerability_count"].(float64) != 1 {
			t.Fatalf("restricted overview counts = %+v", body)
		}
		projects := body["projects"].([]interface{})
		if len(projects) != 1 || projects[0].(map[string]interface{})["id"] != pHidden.ID {
			t.Fatalf("restricted overview projects = %+v", projects)
		}
		severity := body["vulnerabilities_by_severity"].(map[string]interface{})
		if severity["critical"].(float64) != 1 || severity["high"] != nil {
			t.Fatalf("restricted overview severity leaked: %+v", severity)
		}
	}
	if w := env.do(t, userB, http.MethodGet, "/api/companies/"+companyID+"/assets", nil); w.Code != http.StatusOK {
		t.Fatalf("restricted assets status = %d", w.Code)
	} else {
		body := decodeCompanyBody(t, w)
		assets := body["assets"].([]interface{})
		if body["total"].(float64) != 1 || len(assets) != 1 || assets[0].(map[string]interface{})["host"] != "hidden.example.test" {
			t.Fatalf("restricted assets = %+v", body)
		}
	}
	if w := env.do(t, userB, http.MethodGet, "/api/companies/"+companyID+"/vulnerabilities", nil); w.Code != http.StatusOK {
		t.Fatalf("restricted vulns status = %d", w.Code)
	} else {
		body := decodeCompanyBody(t, w)
		vulns := body["vulnerabilities"].([]interface{})
		if body["total"].(float64) != 1 || len(vulns) != 1 || vulns[0].(map[string]interface{})["title"] != "Hidden finding" {
			t.Fatalf("restricted vulns = %+v", body)
		}
	}

	// A user with project/company permissions but no asset permission gets an
	// empty asset section rather than an unfiltered one.
	userNoAsset := companyTestSession(mustCreateCompanyHandlerUser(t, env.db, "company-handler-no-asset"), database.RBACScopeAll,
		"company:read", "project:read", "vulnerability:read")
	if w := env.do(t, userNoAsset, http.MethodGet, "/api/companies/"+companyID+"/overview", nil); w.Code != http.StatusOK {
		t.Fatalf("overview without asset permission status = %d", w.Code)
	} else {
		body := decodeCompanyBody(t, w)
		if body["project_count"].(float64) != 2 || body["asset_count"].(float64) != 0 || body["vulnerability_count"].(float64) != 2 {
			t.Fatalf("overview missing-permission counts = %+v", body)
		}
		if len(body["assets_by_risk"].(map[string]interface{})) != 0 {
			t.Fatalf("assets_by_risk not empty without asset permission: %+v", body)
		}
	}
	if w := env.do(t, userNoAsset, http.MethodGet, "/api/companies/"+companyID+"/assets", nil); w.Code != http.StatusOK {
		t.Fatalf("assets without asset permission status = %d", w.Code)
	} else if body := decodeCompanyBody(t, w); body["total"].(float64) != 0 {
		t.Fatalf("assets leak without asset permission: %+v", body)
	}

	// Full-scope userA sees everything.
	if w := env.do(t, userA, http.MethodGet, "/api/companies/"+companyID+"/overview", nil); w.Code != http.StatusOK {
		t.Fatalf("overview as A status = %d: %s", w.Code, w.Body.String())
	} else {
		body := decodeCompanyBody(t, w)
		if body["project_count"].(float64) != 2 || body["asset_count"].(float64) != 2 || body["vulnerability_count"].(float64) != 2 {
			t.Fatalf("overview as A counts = %+v", body)
		}
	}
	if w := env.do(t, userA, http.MethodGet, "/api/companies/"+companyID+"/projects", nil); w.Code != http.StatusOK {
		t.Fatalf("projects as A status = %d", w.Code)
	} else if body := decodeCompanyBody(t, w); body["total"].(float64) != 2 {
		t.Fatalf("projects as A = %+v", body)
	}

	// A project cannot belong to two companies.
	otherCompany := decodeCompanyBody(t, env.do(t, userA, http.MethodPost, "/api/companies", map[string]interface{}{"name": "Other Co"}))
	otherID := otherCompany["id"].(string)
	if w := env.do(t, userA, http.MethodPost, "/api/companies/"+otherID+"/projects", map[string]interface{}{"project_id": pVisible.ID}); w.Code != http.StatusConflict {
		t.Fatalf("attach project to second company = %d, want 409: %s", w.Code, w.Body.String())
	}

	// Detach a project: requires company:delete and project:write.
	if w := env.do(t, userA, http.MethodDelete, "/api/companies/"+companyID+"/projects/"+pVisible.ID, nil); w.Code != http.StatusOK {
		t.Fatalf("detach status = %d: %s", w.Code, w.Body.String())
	} else if body := decodeCompanyBody(t, w); body["detached"] != true {
		t.Fatalf("detach response = %+v", body)
	}
	if w := env.do(t, userA, http.MethodGet, "/api/companies/"+companyID, nil); w.Code != http.StatusOK {
		t.Fatalf("get after detach status = %d", w.Code)
	} else if body := decodeCompanyBody(t, w); body["project_count"].(float64) != 1 {
		t.Fatalf("project count after detach = %+v", body)
	}
	if w := env.do(t, userA, http.MethodDelete, "/api/companies/"+companyID, nil); w.Code != http.StatusOK {
		t.Fatalf("delete company status = %d: %s", w.Code, w.Body.String())
	}
	if _, err := env.db.GetProject(pHidden.ID); err != nil {
		t.Fatalf("project deleted with company: %v", err)
	}

	// Audit rows exist for the lifecycle and carry no payload secrets.
	logs, err := env.db.ListAuditLogs(database.ListAuditLogsFilter{Category: "company", Limit: 100})
	if err != nil {
		t.Fatalf("list audit logs: %v", err)
	}
	actions := map[string]bool{}
	for _, row := range logs {
		actions[row.Action] = true
	}
	for _, want := range []string{"create_company", "update_company", "attach_project", "detach_project", "delete_company"} {
		if !actions[want] {
			t.Fatalf("missing audit action %q in %+v", want, actions)
		}
	}
}

func TestCompanyHandlerSyncFailClosedBoundsAndAudit(t *testing.T) {
	env := newCompanyTestEnv(t, func(h *CompanyHandler) {
		h.SetInventorySync(true, 4096, 2, 2)
	})
	userA := companyTestSession(mustCreateCompanyHandlerUser(t, env.db, "company-sync-a"), database.RBACScopeAssigned,
		"company:read", "company:write", "project:read", "project:write", "asset:read", "asset:write")
	userA.Username = "company-sync-a"
	foreignOwnerID := mustCreateCompanyHandlerUser(t, env.db, "company-sync-foreign")

	created := decodeCompanyBody(t, env.do(t, userA, http.MethodPost, "/api/companies", map[string]interface{}{"name": "Sync Co"}))
	companyID := created["id"].(string)
	p1 := mustCreateCompanyHandlerProject(t, env.db, "Sync Project One", userA.UserID, true)
	p2 := mustCreateCompanyHandlerProject(t, env.db, "Sync Project Two", userA.UserID, true)
	// p3 is owned by another user and not assigned to userA.
	pOtherUser := mustCreateCompanyHandlerProject(t, env.db, "Foreign Project", foreignOwnerID, false)

	// Disabled sync must fail closed even for an otherwise valid request and
	// must not attach projects or write assets.
	disabled := NewCompanyHandler(env.db, zap.NewNop())
	disabled.SetAudit(env.audit)
	disabled.SetInventorySync(false, 4096, 2, 2)
	env.handler = disabled
	payloadOK := map[string]interface{}{
		"source":      "offline-cmdb",
		"project_ids": []string{p1.ID},
		"assets": []map[string]interface{}{
			{"project_id": p1.ID, "host": "sync.example.test", "port": 443},
		},
	}
	if w := env.do(t, userA, http.MethodPost, "/api/companies/"+companyID+"/sync", payloadOK); w.Code != http.StatusForbidden {
		t.Fatalf("disabled sync status = %d, want 403: %s", w.Code, w.Body.String())
	}
	if ids, _ := env.db.ListCompanyProjectIDs(companyID); len(ids) != 0 {
		t.Fatalf("disabled sync attached projects: %v", ids)
	}
	if _, total, _ := env.db.ListAssets(50, 0, database.AssetListFilter{CompanyID: companyID}, database.RBACListAccess{UserID: userA.UserID, Scope: database.RBACScopeAssigned}); total != 0 {
		t.Fatalf("disabled sync wrote assets: %d", total)
	}

	env.handler = NewCompanyHandler(env.db, zap.NewNop())
	env.handler.SetAudit(env.audit)
	env.handler.SetInventorySync(true, 4096, 2, 2)

	// Missing asset:write is rejected.
	userNoAssetWrite := companyTestSession(userA.UserID, database.RBACScopeAssigned,
		"company:read", "company:write", "project:read", "project:write")
	if w := env.do(t, userNoAssetWrite, http.MethodPost, "/api/companies/"+companyID+"/sync", payloadOK); w.Code != http.StatusForbidden {
		t.Fatalf("sync without asset:write = %d, want 403: %s", w.Code, w.Body.String())
	}
	// Missing project:write is rejected.
	userNoProjectWrite := companyTestSession(userA.UserID, database.RBACScopeAssigned,
		"company:read", "company:write", "asset:write")
	if w := env.do(t, userNoProjectWrite, http.MethodPost, "/api/companies/"+companyID+"/sync", payloadOK); w.Code != http.StatusForbidden {
		t.Fatalf("sync without project:write = %d, want 403: %s", w.Code, w.Body.String())
	}

	// Invalid inputs fail before any attachment/write.
	for name, tc := range map[string]struct {
		body   interface{}
		status int
	}{
		"invalid json":          {"{not json", http.StatusBadRequest},
		"unknown field":         {map[string]interface{}{"source": "x", "project_ids": []string{p1.ID}, "unexpected": true}, http.StatusBadRequest},
		"empty payload":         {map[string]interface{}{}, http.StatusBadRequest},
		"too many projects":     {map[string]interface{}{"project_ids": []string{p1.ID, p2.ID, pOtherUser.ID}}, http.StatusBadRequest},
		"too many assets":       {map[string]interface{}{"assets": []map[string]interface{}{{"project_id": p1.ID, "host": "a.test"}, {"project_id": p1.ID, "host": "b.test"}, {"project_id": p1.ID, "host": "c.test"}}}, http.StatusBadRequest},
		"invalid asset port":    {map[string]interface{}{"project_ids": []string{p1.ID}, "assets": []map[string]interface{}{{"project_id": p1.ID, "host": "a.test", "port": 70000}}}, http.StatusBadRequest},
		"asset outside company": {map[string]interface{}{"assets": []map[string]interface{}{{"project_id": p1.ID, "host": "a.test"}}}, http.StatusBadRequest},
		"too large":             {strings.Repeat(" ", 5000), http.StatusRequestEntityTooLarge},
	} {
		w := env.do(t, userA, http.MethodPost, "/api/companies/"+companyID+"/sync", tc.body)
		if w.Code != tc.status {
			t.Fatalf("%s: status = %d, want %d: %s", name, w.Code, tc.status, w.Body.String())
		}
		if ids, _ := env.db.ListCompanyProjectIDs(companyID); len(ids) != 0 {
			t.Fatalf("%s: rejected sync partially attached projects: %v", name, ids)
		}
		if _, total, _ := env.db.ListAssets(50, 0, database.AssetListFilter{ProjectID: p1.ID}, database.RBACListAccess{Scope: database.RBACScopeAll}); total != 0 {
			t.Fatalf("%s: rejected sync wrote assets: %d", name, total)
		}
	}

	// Project without project:write access is rejected before anything writes.
	if w := env.do(t, userA, http.MethodPost, "/api/companies/"+companyID+"/sync", map[string]interface{}{
		"project_ids": []string{p1.ID, pOtherUser.ID},
	}); w.Code != http.StatusForbidden {
		t.Fatalf("sync foreign project = %d, want 403: %s", w.Code, w.Body.String())
	}
	if ids, _ := env.db.ListCompanyProjectIDs(companyID); len(ids) != 0 {
		t.Fatalf("foreign project rejection partially attached: %v", ids)
	}

	// Project attached to another company conflicts and writes nothing.
	otherCompany := decodeCompanyBody(t, env.do(t, userA, http.MethodPost, "/api/companies", map[string]interface{}{"name": "Other Sync Co"}))
	otherID := otherCompany["id"].(string)
	// userA does not own the other company; assign it so attach succeeds.
	ownerSessionA := companyTestSession(mustCreateCompanyHandlerUser(t, env.db, "company-sync-other-owner"), database.RBACScopeAssigned,
		"company:read", "company:write", "project:read", "project:write", "asset:write")
	if err := env.db.AssignResourceToUser(ownerSessionA.UserID, "company", otherID); err != nil {
		t.Fatal(err)
	}
	// Create an owned/assigned project for the conflict.
	pConflict := mustCreateCompanyHandlerProject(t, env.db, "Conflict Project", ownerSessionA.UserID, true)
	if w := env.do(t, ownerSessionA, http.MethodPost, "/api/companies/"+otherID+"/projects", map[string]interface{}{"project_id": pConflict.ID}); w.Code != http.StatusOK {
		t.Fatalf("attach conflict project status = %d: %s", w.Code, w.Body.String())
	}
	if err := env.db.AssignResourceToUser(userA.UserID, "project", pConflict.ID); err != nil {
		t.Fatal(err)
	}
	if w := env.do(t, userA, http.MethodPost, "/api/companies/"+companyID+"/sync", map[string]interface{}{
		"project_ids": []string{p2.ID, pConflict.ID},
	}); w.Code != http.StatusConflict {
		t.Fatalf("sync conflict company project = %d, want 409: %s", w.Code, w.Body.String())
	}
	if ids, _ := env.db.ListCompanyProjectIDs(companyID); len(ids) != 0 {
		t.Fatalf("conflict rejection partially attached: %v", ids)
	}

	// asset:write's permission scope can be narrower than project:write's.
	// Here project:write is global but asset:write is assigned to no projects,
	// so the asset write check must fail before the project is attached.
	narrowSession := companyTestSession(mustCreateCompanyHandlerUser(t, env.db, "company-sync-narrow"), database.RBACScopeAll,
		"company:read", "company:write", "project:write", "asset:write")
	narrowSession.PermissionScopes = map[string]string{
		"company:write": database.RBACScopeAll,
		"project:write": database.RBACScopeAll,
		"asset:write":   database.RBACScopeAssigned,
	}
	narrowCompany := decodeCompanyBody(t, env.do(t, narrowSession, http.MethodPost, "/api/companies", map[string]interface{}{"name": "Narrow Co"}))
	narrowID := narrowCompany["id"].(string)
	pNarrow := mustCreateCompanyHandlerProject(t, env.db, "Narrow Project", foreignOwnerID, false)
	if w := env.do(t, narrowSession, http.MethodPost, "/api/companies/"+narrowID+"/sync", map[string]interface{}{
		"project_ids": []string{pNarrow.ID},
		"assets":      []map[string]interface{}{{"project_id": pNarrow.ID, "host": "narrow.example.test"}},
	}); w.Code != http.StatusForbidden {
		t.Fatalf("narrow asset scope sync = %d, want 403: %s", w.Code, w.Body.String())
	}
	if ids, _ := env.db.ListCompanyProjectIDs(narrowID); len(ids) != 0 {
		t.Fatalf("narrow asset scope sync partially attached: %v", ids)
	}

	// Successful sync: bounded payload, whitelisted fields only, deterministic
	// digest recorded in audit without leaking payload content.
	secretMarker := "payload-secret-marker-9f3a"
	rawPayload := `{"source":"offline-cmdb","project_ids":["` + p1.ID + `"],"assets":[{"project_id":"` + p1.ID + `","host":"sync.example.test","port":443,"title":"` + secretMarker + `","criticality":"high","tags":["prod"]}]}`
	if w := env.do(t, userA, http.MethodPost, "/api/companies/"+companyID+"/sync", rawPayload); w.Code != http.StatusOK {
		t.Fatalf("sync success status = %d: %s", w.Code, w.Body.String())
	} else {
		body := decodeCompanyBody(t, w)
		sum := sha256.Sum256([]byte(rawPayload))
		if body["digest"] != hex.EncodeToString(sum[:]) {
			t.Fatalf("digest = %v, want %s", body["digest"], hex.EncodeToString(sum[:]))
		}
		if body["attached_projects"].(float64) != 1 || body["asset_count"].(float64) != 1 {
			t.Fatalf("sync response = %+v", body)
		}
		assets := body["assets"].(map[string]interface{})
		if assets["created"].(float64) != 1 {
			t.Fatalf("sync asset result = %+v", assets)
		}
	}
	if ids, _ := env.db.ListCompanyProjectIDs(companyID); len(ids) != 1 || ids[0] != p1.ID {
		t.Fatalf("attached ids = %v", ids)
	}
	assets, total, err := env.db.ListAssets(50, 0, database.AssetListFilter{CompanyID: companyID}, database.RBACListAccess{Scope: database.RBACScopeAll})
	if err != nil || total != 1 || len(assets) != 1 {
		t.Fatalf("synced assets total=%d assets=%v err=%v", total, assets, err)
	}
	if assets[0].Host != "sync.example.test" || assets[0].Port != 443 || assets[0].Title != secretMarker || assets[0].Criticality != "high" || len(assets[0].Tags) != 1 || assets[0].Tags[0] != "prod" {
		t.Fatalf("synced asset fields = %+v", assets[0])
	}

	// A repeat of the same payload is idempotent for membership and deduplicates
	// the asset (updated, not duplicated).
	if w := env.do(t, userA, http.MethodPost, "/api/companies/"+companyID+"/sync", rawPayload); w.Code != http.StatusOK {
		t.Fatalf("repeat sync status = %d: %s", w.Code, w.Body.String())
	} else {
		body := decodeCompanyBody(t, w)
		if body["attached_projects"].(float64) != 0 {
			t.Fatalf("repeat sync attached = %v", body["attached_projects"])
		}
	}
	if _, total, _ := env.db.ListAssets(50, 0, database.AssetListFilter{CompanyID: companyID}, database.RBACListAccess{Scope: database.RBACScopeAll}); total != 1 {
		t.Fatalf("repeat sync duplicated assets: total=%d", total)
	}

	// Audit recorded source/digest/counts and no payload content.
	logs, err := env.db.ListAuditLogs(database.ListAuditLogsFilter{Category: "company", Action: "inventory_sync", Limit: 20})
	if err != nil {
		t.Fatalf("list audit logs: %v", err)
	}
	if len(logs) == 0 {
		t.Fatal("missing inventory_sync audit row")
	}
	foundSuccess := false
	for _, row := range logs {
		if row.Result != "success" {
			continue
		}
		foundSuccess = true
		detailJSON, _ := json.Marshal(row.Detail)
		if strings.Contains(string(detailJSON), secretMarker) {
			t.Fatalf("audit detail leaked payload content: %s", detailJSON)
		}
		sum := sha256.Sum256([]byte(rawPayload))
		if row.Detail["digest"] != hex.EncodeToString(sum[:]) {
			t.Fatalf("audit digest = %v, want %s", row.Detail["digest"], hex.EncodeToString(sum[:]))
		}
		if row.Detail["source"] != "offline-cmdb" || row.Detail["asset_count"].(float64) != 1 {
			t.Fatalf("audit detail = %+v", row.Detail)
		}
	}
	if !foundSuccess {
		t.Fatalf("no successful inventory_sync audit row: %+v", logs)
	}
}

func TestCompanyHandlerSyncConnector(t *testing.T) {
	const token = "handler-connector-token-4d8c"
	t.Setenv("KESTREL_TEST_CMDB_TOKEN", token)

	env := newCompanyTestEnv(t, func(h *CompanyHandler) {
		h.SetInventorySync(true, 4096, 2, 2)
	})
	userA := companyTestSession(mustCreateCompanyHandlerUser(t, env.db, "company-connector-a"), database.RBACScopeAssigned,
		"company:read", "company:write", "project:read", "project:write", "asset:read", "asset:write")
	userA.Username = "company-connector-a"
	created := decodeCompanyBody(t, env.do(t, userA, http.MethodPost, "/api/companies", map[string]interface{}{"name": "Connector Co"}))
	companyID := created["id"].(string)
	p1 := mustCreateCompanyHandlerProject(t, env.db, "Connector Project", userA.UserID, true)

	secretMarker := "connector-payload-secret-7b1e"
	rawPayload := `{"project_ids":["` + p1.ID + `"],"assets":[{"project_id":"` + p1.ID + `","host":"connector.example.test","port":8443,"title":"` + secretMarker + `"}]}`

	var hits atomic.Int32
	var mode atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "missing bearer token", http.StatusUnauthorized)
			return
		}
		switch mode.Load() {
		case 1:
			http.Error(w, "upstream failure "+token, http.StatusInternalServerError)
		case 2:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"project_ids":[`))
		case 3:
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte(rawPayload))
		case 4:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"project_ids":["` + p1.ID + `"],"pad":"` + strings.Repeat("x", 5000) + `"}`))
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(rawPayload))
		}
	}))
	defer server.Close()

	cfg := &config.Config{}
	cfg.Companies.InventorySyncEnabled = true
	cfg.Companies.SyncConnectors = inventoryconnector.SyncConnectorsConfig{
		Enabled:           true,
		AllowPrivate:      true,
		AllowInsecureHTTP: true,
		Connectors: map[string]inventoryconnector.ConnectorConfig{
			"cmdb": {URL: server.URL + "/export?apikey=query-secret-do-not-log", TokenEnv: "KESTREL_TEST_CMDB_TOKEN"},
		},
	}
	set, err := inventoryconnector.NewConnectorSet(cfg.Companies.SyncConnectors)
	if err != nil {
		t.Fatalf("NewConnectorSet: %v", err)
	}

	// Connectors are off until explicitly attached to the handler.
	if w := env.do(t, userA, http.MethodPost, "/api/companies/"+companyID+"/sync/connector/cmdb", nil); w.Code != http.StatusForbidden {
		t.Fatalf("disabled connectors status = %d, want 403: %s", w.Code, w.Body.String())
	}
	if hits.Load() != 0 {
		t.Fatalf("disabled connectors contacted server %d times", hits.Load())
	}
	env.handler.SetInventoryConnectors(set)

	// Missing asset:write and project:write fail before any outbound request.
	userNoAssetWrite := companyTestSession(userA.UserID, database.RBACScopeAssigned, "company:read", "company:write", "project:write")
	if w := env.do(t, userNoAssetWrite, http.MethodPost, "/api/companies/"+companyID+"/sync/connector/cmdb", nil); w.Code != http.StatusForbidden {
		t.Fatalf("connector without asset:write = %d, want 403: %s", w.Code, w.Body.String())
	}
	userNoProjectWrite := companyTestSession(userA.UserID, database.RBACScopeAssigned, "company:read", "company:write", "asset:write")
	if w := env.do(t, userNoProjectWrite, http.MethodPost, "/api/companies/"+companyID+"/sync/connector/cmdb", nil); w.Code != http.StatusForbidden {
		t.Fatalf("connector without project:write = %d, want 403: %s", w.Code, w.Body.String())
	}
	if w := env.do(t, userA, http.MethodPost, "/api/companies/"+companyID+"/sync/connector/missing", nil); w.Code != http.StatusNotFound {
		t.Fatalf("unknown connector status = %d, want 404: %s", w.Code, w.Body.String())
	}
	if hits.Load() != 0 {
		t.Fatalf("pre-fetch validation contacted server %d times", hits.Load())
	}

	// Fetch and payload failures fail closed with no partial writes.
	for name, tc := range map[string]struct {
		mode   int32
		status int
	}{
		"upstream 500":       {1, http.StatusBadGateway},
		"invalid json":       {2, http.StatusBadRequest},
		"wrong content type": {3, http.StatusBadGateway},
		"payload too large":  {4, http.StatusBadRequest},
	} {
		mode.Store(tc.mode)
		w := env.do(t, userA, http.MethodPost, "/api/companies/"+companyID+"/sync/connector/cmdb", nil)
		if w.Code != tc.status {
			t.Fatalf("%s: status = %d, want %d: %s", name, w.Code, tc.status, w.Body.String())
		}
		if strings.Contains(w.Body.String(), token) || strings.Contains(w.Body.String(), "query-secret-do-not-log") || strings.Contains(w.Body.String(), secretMarker) {
			t.Fatalf("%s: response leaked secret: %s", name, w.Body.String())
		}
		if ids, _ := env.db.ListCompanyProjectIDs(companyID); len(ids) != 0 {
			t.Fatalf("%s: failed connector sync attached projects: %v", name, ids)
		}
		if _, total, _ := env.db.ListAssets(50, 0, database.AssetListFilter{ProjectID: p1.ID}, database.RBACListAccess{Scope: database.RBACScopeAll}); total != 0 {
			t.Fatalf("%s: failed connector sync wrote assets: %d", name, total)
		}
	}

	// Successful connector sync: exact upstream bytes keep their digest, the
	// source defaults to connector:<id>, and audit records the connector ID.
	mode.Store(0)
	w := env.do(t, userA, http.MethodPost, "/api/companies/"+companyID+"/sync/connector/cmdb", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("connector sync status = %d: %s", w.Code, w.Body.String())
	}
	body := decodeCompanyBody(t, w)
	sum := sha256.Sum256([]byte(rawPayload))
	if body["connector_id"] != "cmdb" || body["source"] != "connector:cmdb" || body["digest"] != hex.EncodeToString(sum[:]) {
		t.Fatalf("connector sync response = %+v", body)
	}
	if body["attached_projects"].(float64) != 1 || body["asset_count"].(float64) != 1 {
		t.Fatalf("connector sync counts = %+v", body)
	}
	if ids, _ := env.db.ListCompanyProjectIDs(companyID); len(ids) != 1 || ids[0] != p1.ID {
		t.Fatalf("connector sync attached ids = %v", ids)
	}
	assets, total, err := env.db.ListAssets(50, 0, database.AssetListFilter{CompanyID: companyID}, database.RBACListAccess{Scope: database.RBACScopeAll})
	if err != nil || total != 1 || len(assets) != 1 || assets[0].Host != "connector.example.test" || assets[0].Title != secretMarker {
		t.Fatalf("connector synced assets total=%d assets=%+v err=%v", total, assets, err)
	}

	mode.Store(0)
	w = env.do(t, userA, http.MethodPost, "/api/companies/"+companyID+"/sync/connector/cmdb", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("repeat connector sync status = %d: %s", w.Code, w.Body.String())
	}
	if repeat := decodeCompanyBody(t, w); repeat["attached_projects"].(float64) != 0 {
		t.Fatalf("repeat connector sync attached = %v", repeat["attached_projects"])
	}
	if _, total, _ := env.db.ListAssets(50, 0, database.AssetListFilter{CompanyID: companyID}, database.RBACListAccess{Scope: database.RBACScopeAll}); total != 1 {
		t.Fatalf("repeat connector sync duplicated assets: total=%d", total)
	}

	logs, err := env.db.ListAuditLogs(database.ListAuditLogsFilter{Category: "company", Action: "inventory_sync", Limit: 50})
	if err != nil {
		t.Fatalf("list audit logs: %v", err)
	}
	foundSuccess := false
	for _, row := range logs {
		detailJSON, _ := json.Marshal(row.Detail)
		if strings.Contains(string(detailJSON), token) || strings.Contains(string(detailJSON), secretMarker) || strings.Contains(string(detailJSON), "query-secret-do-not-log") {
			t.Fatalf("audit detail leaked secret: %s", detailJSON)
		}
		if row.Result == "success" && row.Detail["connector_id"] == "cmdb" && row.Detail["source"] == "connector:cmdb" {
			foundSuccess = true
			if row.Detail["digest"] != hex.EncodeToString(sum[:]) {
				t.Fatalf("audit digest = %v", row.Detail["digest"])
			}
		}
	}
	if !foundSuccess {
		t.Fatalf("missing connector sync audit row with connector_id: %+v", logs)
	}
	failedLogs, err := env.db.ListAuditLogs(database.ListAuditLogsFilter{Category: "company", Action: "inventory_sync_connector", Limit: 20})
	if err != nil {
		t.Fatalf("list connector audit logs: %v", err)
	}
	if len(failedLogs) == 0 {
		t.Fatal("missing connector fetch failure audit row")
	}
}
