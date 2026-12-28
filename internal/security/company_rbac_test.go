package security

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"kestrel/internal/database"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

func TestCompanyPermissionMapping(t *testing.T) {
	cases := []struct {
		method string
		path   string
		want   string
	}{
		{http.MethodGet, "/api/companies", "company:read"},
		{http.MethodHead, "/api/companies", "company:read"},
		{http.MethodPost, "/api/companies", "company:write"},
		{http.MethodGet, "/api/companies/c1", "company:read"},
		{http.MethodPut, "/api/companies/c1", "company:write"},
		{http.MethodDelete, "/api/companies/c1", "company:delete"},
		{http.MethodGet, "/api/companies/c1/projects", "company:read"},
		{http.MethodPost, "/api/companies/c1/projects", "company:write"},
		{http.MethodDelete, "/api/companies/c1/projects/p1", "company:delete"},
		{http.MethodGet, "/api/companies/c1/assets", "company:read"},
		{http.MethodGet, "/api/companies/c1/vulnerabilities", "company:read"},
		{http.MethodGet, "/api/companies/c1/overview", "company:read"},
		{http.MethodPost, "/api/companies/c1/sync", "company:write"},
		{http.MethodPost, "/api/companies/c1/sync/connector/cmdb", "company:write"},
	}
	for _, tc := range cases {
		if got := permissionForRequest(tc.method, tc.path); got != tc.want {
			t.Errorf("%s %s -> %q, want %q", tc.method, tc.path, got, tc.want)
		}
		if _, ok := PermissionCatalog[tc.want]; !ok {
			t.Errorf("permission %q missing from catalog", tc.want)
		}
	}
}

func TestCompanyResourceAccessGuardedByMiddleware(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, err := database.NewDB(filepath.Join(t.TempDir(), "company-rbac.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	user, err := db.CreateRBACUser("company-op", "Company Op", "hash", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	company, err := db.CreateCompany(&database.Company{Name: "Middleware Co"})
	if err != nil {
		t.Fatal(err)
	}
	project, err := db.CreateProject(&database.Project{Name: "Middleware Project"})
	if err != nil {
		t.Fatal(err)
	}

	newRouter := func(perms map[string]bool) *gin.Engine {
		router := gin.New()
		router.Use(func(c *gin.Context) {
			c.Set(ContextSessionKey, Session{
				UserID:      user.ID,
				Username:    user.Username,
				Permissions: perms,
				Scope:       database.RBACScopeAssigned,
			})
			c.Next()
		})
		router.Use(RBACMiddleware(db))
		ok := func(c *gin.Context) { c.JSON(http.StatusOK, gin.H{"ok": true}) }
		router.GET("/api/companies/:id", ok)
		router.PUT("/api/companies/:id", ok)
		router.DELETE("/api/companies/:id", ok)
		router.DELETE("/api/companies/:id/projects/:projectId", ok)
		router.GET("/api/companies/:id/overview", ok)
		router.POST("/api/companies/:id/sync", ok)
		router.POST("/api/companies/:id/sync/connector/:connector", ok)
		return router
	}
	do := func(router *gin.Engine, method, path string) int {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(method, path, nil))
		return w.Code
	}
	readWrite := map[string]bool{"company:read": true, "company:write": true, "company:delete": true}
	router := newRouter(readWrite)

	// Unassigned company is denied for every company resource route.
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/api/companies/" + company.ID},
		{http.MethodPut, "/api/companies/" + company.ID},
		{http.MethodDelete, "/api/companies/" + company.ID},
		{http.MethodGet, "/api/companies/" + company.ID + "/overview"},
		{http.MethodPost, "/api/companies/" + company.ID + "/sync"},
		{http.MethodPost, "/api/companies/" + company.ID + "/sync/connector/cmdb"},
		{http.MethodDelete, "/api/companies/" + company.ID + "/projects/" + project.ID},
	} {
		if code := do(router, tc.method, tc.path); code != http.StatusForbidden {
			t.Fatalf("unassigned %s %s = %d, want 403", tc.method, tc.path, code)
		}
	}

	if err := db.AssignResourceToUser(user.ID, "company", company.ID); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/api/companies/" + company.ID},
		{http.MethodPut, "/api/companies/" + company.ID},
		{http.MethodGet, "/api/companies/" + company.ID + "/overview"},
		{http.MethodPost, "/api/companies/" + company.ID + "/sync"},
		{http.MethodPost, "/api/companies/" + company.ID + "/sync/connector/cmdb"},
		{http.MethodDelete, "/api/companies/" + company.ID + "/projects/" + project.ID},
	} {
		if code := do(router, tc.method, tc.path); code != http.StatusOK {
			t.Fatalf("assigned %s %s = %d, want 200", tc.method, tc.path, code)
		}
	}

	// Read permissions do not authorize write/delete routes.
	readOnly := newRouter(map[string]bool{"company:read": true})
	for _, tc := range []struct{ method, path string }{
		{http.MethodPut, "/api/companies/" + company.ID},
		{http.MethodDelete, "/api/companies/" + company.ID},
		{http.MethodPost, "/api/companies/" + company.ID + "/sync"},
		{http.MethodPost, "/api/companies/" + company.ID + "/sync/connector/cmdb"},
		{http.MethodDelete, "/api/companies/" + company.ID + "/projects/" + project.ID},
	} {
		if code := do(readOnly, tc.method, tc.path); code != http.StatusForbidden {
			t.Fatalf("read-only %s %s = %d, want 403", tc.method, tc.path, code)
		}
	}
	// Company assignment alone does not grant project route access.
	projectRouter := gin.New()
	projectRouter.Use(func(c *gin.Context) {
		c.Set(ContextSessionKey, Session{
			UserID:      user.ID,
			Username:    user.Username,
			Permissions: map[string]bool{"project:read": true},
			Scope:       database.RBACScopeAssigned,
		})
		c.Next()
	})
	projectRouter.Use(RBACMiddleware(db))
	projectRouter.GET("/api/projects/:id", func(c *gin.Context) { c.JSON(http.StatusOK, gin.H{"ok": true}) })
	if code := do(projectRouter, http.MethodGet, "/api/projects/"+project.ID); code != http.StatusForbidden {
		t.Fatalf("company assignment widened project route access: %d, want 403", code)
	}
}

func TestBatchQueueResourceAccessGuardedByProjectAssignment(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, err := database.NewDB(filepath.Join(t.TempDir(), "batch-rbac.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	user, err := db.CreateRBACUser("batch-member", "Batch Member", "hash", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	visibleProject, err := db.CreateProject(&database.Project{Name: "Visible"})
	if err != nil {
		t.Fatal(err)
	}
	hiddenProject, err := db.CreateProject(&database.Project{Name: "Hidden"})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AssignResourceToUser(user.ID, "project", visibleProject.ID); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateBatchQueue("q_visible", "visible", "", "eino_single", "manual", "", nil, visibleProject.ID, 1, []map[string]interface{}{{"id": "t1", "message": "a"}}); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateBatchQueue("q_hidden", "hidden", "", "eino_single", "manual", "", nil, hiddenProject.ID, 1, []map[string]interface{}{{"id": "t2", "message": "b"}}); err != nil {
		t.Fatal(err)
	}
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set(ContextSessionKey, Session{
			UserID:      user.ID,
			Username:    user.Username,
			Permissions: map[string]bool{"tasks:read": true},
			Scope:       database.RBACScopeAssigned,
		})
		c.Next()
	})
	router.Use(RBACMiddleware(db))
	router.GET("/api/batch-tasks/:queueId", func(c *gin.Context) { c.JSON(http.StatusOK, gin.H{"ok": true}) })
	for _, tc := range []struct {
		queueID string
		want    int
	}{
		{"q_visible", http.StatusOK},
		{"q_hidden", http.StatusForbidden},
	} {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/batch-tasks/"+tc.queueID, nil))
		if w.Code != tc.want {
			t.Fatalf("queue %s status = %d, want %d: %s", tc.queueID, w.Code, tc.want, w.Body.String())
		}
	}
}
