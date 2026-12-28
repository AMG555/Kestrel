package security

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"kestrel/internal/database"

	"github.com/gin-gonic/gin"
)

func TestRBACMiddlewareUsesMatchedFullPath(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set(ContextSessionKey, Session{
			UserID:      "u1",
			Username:    "operator",
			Permissions: map[string]bool{"project:read": true},
			Scope:       database.RBACScopeAll,
		})
		c.Next()
	})
	router.Use(RBACMiddleware(nil))
	router.GET("/api/projects/:id", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"ok": true})
	})

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/projects/p1", nil)
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d: %s", w.Code, http.StatusOK, w.Body.String())
	}
}

func TestRBACMiddlewareRejectsMissingPermission(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set(ContextSessionKey, Session{
			UserID:      "u1",
			Username:    "viewer",
			Permissions: map[string]bool{"project:read": true},
			Scope:       database.RBACScopeAll,
		})
		c.Next()
	})
	router.Use(RBACMiddleware(nil))
	router.POST("/api/projects", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"ok": true})
	})

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/projects", nil)
	router.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusForbidden)
	}
}

func TestRBACMiddlewareRejectsUnmappedProtectedRoute(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set(ContextSessionKey, Session{
			UserID:      "u1",
			Username:    "admin",
			Permissions: allPermissions(),
			Scope:       database.RBACScopeAll,
		})
		c.Next()
	})
	router.Use(RBACMiddleware(nil))
	router.GET("/api/new-module", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"ok": true})
	})

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/new-module", nil)
	router.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusForbidden)
	}
}

func TestRBACMiddlewareMapsOpenAPISpec(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set(ContextSessionKey, Session{
			UserID:      "u1",
			Username:    "viewer",
			Permissions: map[string]bool{"openapi:read": true},
			Scope:       database.RBACScopeAll,
		})
		c.Next()
	})
	router.Use(RBACMiddleware(nil))
	router.GET("/api/openapi/spec", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"ok": true})
	})

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/openapi/spec", nil)
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d: %s", w.Code, http.StatusOK, w.Body.String())
	}
}

func TestRBACResourcePickerRequiresWritePermission(t *testing.T) {
	if got := permissionForRequest(http.MethodGet, "/api/rbac/resources"); got != "rbac:write" {
		t.Fatalf("picker permission = %q, want rbac:write", got)
	}
	if got := permissionForRequest(http.MethodGet, "/api/rbac/resource-assignments"); got != "rbac:read" {
		t.Fatalf("assignment list permission = %q, want rbac:read", got)
	}
}

func TestRBACMiddlewareMapsTokenUsageStatsToDashboardRead(t *testing.T) {
	if got := permissionForRequest(http.MethodGet, "/api/usage/tokens"); got != "dashboard:read" {
		t.Fatalf("token usage permission = %q, want dashboard:read", got)
	}
}

func TestMCPInvocationPermissionIsSeparateFromMCPAdministration(t *testing.T) {
	if got := permissionForRequest(http.MethodPost, "/api/mcp"); got != "mcp:execute" {
		t.Fatalf("MCP invocation permission = %q, want mcp:execute", got)
	}
	if got := permissionForRequest(http.MethodPut, "/api/external-mcp/example"); got != "mcp:write" {
		t.Fatalf("external MCP admin permission = %q, want mcp:write", got)
	}
}

func TestConfigToolsReadAllowsMCPReadWithoutConfigRead(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set(ContextSessionKey, Session{
			UserID:      "viewer",
			Username:    "viewer",
			Permissions: map[string]bool{"mcp:read": true},
			Scope:       database.RBACScopeAssigned,
		})
		c.Next()
	})
	router.Use(RBACMiddleware(nil))
	router.GET("/api/config/tools", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"tools": []any{}})
	})

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/config/tools", nil)
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d: %s", w.Code, http.StatusOK, w.Body.String())
	}
}

func TestWorkflowRunPermissionIsSeparateFromDefinitionManagement(t *testing.T) {
	if got := permissionForRequest(http.MethodPost, "/api/workflows/runs/run-1/resume"); got != "workflow:execute" {
		t.Fatalf("resume permission = %q, want workflow:execute", got)
	}
	if got := permissionForRequest(http.MethodPost, "/api/workflows/generate-draft"); got != "workflow:write" {
		t.Fatalf("generate draft permission = %q, want workflow:write", got)
	}
	if got := permissionForRequest(http.MethodPut, "/api/workflows/workflow-1"); got != "workflow:write" {
		t.Fatalf("definition permission = %q, want workflow:write", got)
	}
	if isProcessGlobalMutationPath("/workflows/generate-draft") {
		t.Fatalf("generate draft should not be treated as a process-global mutation")
	}
}

func TestRBACDenyHookReceivesDeniedDecision(t *testing.T) {
	gin.SetMode(gin.TestMode)
	called := false
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set(ContextSessionKey, Session{UserID: "viewer", Permissions: map[string]bool{"project:read": true}, Scope: database.RBACScopeAssigned})
		c.Next()
	})
	router.Use(RBACMiddlewareWithDenyHook(nil, func(_ *gin.Context, reason, permission string) {
		called = reason == "permission_denied" && permission == "project:write"
	}))
	router.POST("/api/projects", func(c *gin.Context) { c.Status(http.StatusNoContent) })
	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/projects", nil))
	if w.Code != http.StatusForbidden || !called {
		t.Fatalf("denial = status %d, hook called %v", w.Code, called)
	}
}

func TestRBACMiddlewareBindsPermissionSpecificScope(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set(ContextSessionKey, Session{
			UserID: "mixed", Scope: database.RBACScopeAll,
			Permissions:      map[string]bool{"project:read": true, "project:write": true},
			PermissionScopes: map[string]string{"project:read": database.RBACScopeAll, "project:write": database.RBACScopeOwn},
		})
		c.Next()
	})
	router.Use(RBACMiddleware(nil))
	handler := func(c *gin.Context) {
		session, _ := CurrentSession(c)
		c.String(http.StatusOK, session.Scope)
	}
	router.GET("/api/projects/:id", handler)
	router.PUT("/api/projects/:id", handler)

	for _, tc := range []struct{ method, want string }{
		{http.MethodGet, database.RBACScopeAll},
		{http.MethodPut, database.RBACScopeOwn},
	} {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(tc.method, "/api/projects/p1", nil))
		if w.Code != http.StatusOK || w.Body.String() != tc.want {
			t.Fatalf("%s scope response = %d/%q, want 200/%q", tc.method, w.Code, w.Body.String(), tc.want)
		}
	}
}

func TestRBACMiddlewareRejectsAssignedScopeForGlobalMonitorAggregates(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, tc := range []struct {
		method     string
		path       string
		permission string
	}{
		{method: http.MethodGet, path: "/api/monitor/stats", permission: "monitor:read"},
	} {
		t.Run(tc.path, func(t *testing.T) {
			router := gin.New()
			router.Use(func(c *gin.Context) {
				c.Set(ContextSessionKey, Session{
					UserID: "assigned-user", Permissions: map[string]bool{tc.permission: true}, Scope: database.RBACScopeAssigned,
				})
				c.Next()
			})
			router.Use(RBACMiddleware(&database.DB{}))
			router.Handle(tc.method, tc.path, func(c *gin.Context) { c.Status(http.StatusOK) })

			w := httptest.NewRecorder()
			router.ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, nil))
			if w.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want %d", w.Code, http.StatusForbidden)
			}
		})
	}
}

func TestAssignedScopeCannotReadOrMutateGlobalTrafficLog(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cases := []struct {
		method     string
		path       string
		permission string
	}{
		{http.MethodGet, "/api/traffic", "audit:read"},
		{http.MethodGet, "/api/traffic/export", "audit:read"},
		{http.MethodGet, "/api/traffic/ex-1", "audit:read"},
		{http.MethodDelete, "/api/traffic", "audit:delete"},
		{http.MethodDelete, "/api/traffic/ex-1", "audit:delete"},
		{http.MethodPost, "/api/traffic/ex-1/replay", "mcp:execute"},
		{http.MethodPost, "/api/traffic/ingest", "audit:write"},
	}
	for _, tc := range cases {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			router := gin.New()
			router.Use(func(c *gin.Context) {
				c.Set(ContextSessionKey, Session{
					UserID: "assigned-user", Scope: database.RBACScopeAssigned,
					Permissions:      map[string]bool{tc.permission: true},
					PermissionScopes: map[string]string{tc.permission: database.RBACScopeAssigned},
				})
				c.Next()
			})
			router.Use(RBACMiddleware(&database.DB{}))
			router.Handle(tc.method, tc.path, func(c *gin.Context) { c.Status(http.StatusOK) })

			w := httptest.NewRecorder()
			router.ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, nil))
			if w.Code != http.StatusForbidden {
				t.Fatalf("assigned traffic status = %d, want 403: %s", w.Code, w.Body.String())
			}
		})
	}
}

func TestAllScopeCanUseTrafficLogRoutes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, tc := range []struct {
		method     string
		path       string
		permission string
	}{
		{http.MethodGet, "/api/traffic", "audit:read"},
		{http.MethodPost, "/api/traffic/ex-1/replay", "mcp:execute"},
		{http.MethodPost, "/api/traffic/ingest", "audit:write"},
	} {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			router := gin.New()
			router.Use(func(c *gin.Context) {
				c.Set(ContextSessionKey, Session{
					UserID: "auditor", Scope: database.RBACScopeAll,
					Permissions:      map[string]bool{tc.permission: true},
					PermissionScopes: map[string]string{tc.permission: database.RBACScopeAll},
				})
				c.Next()
			})
			router.Use(RBACMiddleware(&database.DB{}))
			router.Handle(tc.method, tc.path, func(c *gin.Context) { c.Status(http.StatusOK) })

			w := httptest.NewRecorder()
			router.ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, nil))
			if w.Code != http.StatusOK {
				t.Fatalf("all-scope traffic status = %d, want 200: %s", w.Code, w.Body.String())
			}
		})
	}
}

func TestAssignedScopeCannotUseSharedBrowserSessions(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cases := []struct {
		method     string
		path       string
		permission string
	}{
		{http.MethodGet, "/api/browser", "browser:read"},
		{http.MethodPost, "/api/browser", "browser:control"},
		{http.MethodPost, "/api/browser/auth-capture", "browser:control"},
		{http.MethodGet, "/api/browser/s1/snapshot", "browser:read"},
		{http.MethodPost, "/api/browser/s1/input", "browser:control"},
		{http.MethodPost, "/api/browser/s1/network/export", "browser:control"},
		{http.MethodDelete, "/api/browser/s1", "browser:control"},
	}
	for _, tc := range cases {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			router := gin.New()
			router.Use(func(c *gin.Context) {
				c.Set(ContextSessionKey, Session{
					UserID: "assigned-user", Scope: database.RBACScopeAssigned,
					Permissions:      map[string]bool{tc.permission: true, "audit:write": true},
					PermissionScopes: map[string]string{tc.permission: database.RBACScopeAssigned, "audit:write": database.RBACScopeAssigned},
				})
				c.Next()
			})
			router.Use(RBACMiddleware(&database.DB{}))
			router.Handle(tc.method, tc.path, func(c *gin.Context) { c.Status(http.StatusOK) })

			w := httptest.NewRecorder()
			router.ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, nil))
			if w.Code != http.StatusForbidden {
				t.Fatalf("assigned browser status = %d, want 403: %s", w.Code, w.Body.String())
			}
		})
	}
}

func TestAllScopeCanUseSharedBrowserRoutes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, tc := range []struct {
		method     string
		path       string
		permission string
	}{
		{http.MethodGet, "/api/browser", "browser:read"},
		{http.MethodPost, "/api/browser", "browser:control"},
		{http.MethodGet, "/api/browser/s1/network", "browser:read"},
	} {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			router := gin.New()
			router.Use(func(c *gin.Context) {
				c.Set(ContextSessionKey, Session{
					UserID: "operator", Scope: database.RBACScopeAll,
					Permissions:      map[string]bool{tc.permission: true},
					PermissionScopes: map[string]string{tc.permission: database.RBACScopeAll},
				})
				c.Next()
			})
			router.Use(RBACMiddleware(&database.DB{}))
			router.Handle(tc.method, tc.path, func(c *gin.Context) { c.Status(http.StatusOK) })

			w := httptest.NewRecorder()
			router.ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, nil))
			if w.Code != http.StatusOK {
				t.Fatalf("all-scope browser status = %d, want 200: %s", w.Code, w.Body.String())
			}
		})
	}
}

func TestAssignedScopeCannotMutateProcessGlobalAssets(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodPut, "/api/roles/demo"},
		{http.MethodPut, "/api/skills/demo"},
		{http.MethodPut, "/api/external-mcp/demo"},
		{http.MethodPut, "/api/workflows/demo"},
		{http.MethodPut, "/api/knowledge/items/demo"},
		{http.MethodPut, "/api/config"},
		{http.MethodPut, "/api/tool-guard"},
		{http.MethodPost, "/api/storage/cleanup"},
		{http.MethodPost, "/api/system/budget/resume"},
		{http.MethodPost, "/api/rbac/users"},
		{http.MethodPut, "/api/users/demo"},
	} {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			permission := permissionForRequest(tc.method, tc.path)
			router := gin.New()
			router.Use(func(c *gin.Context) {
				c.Set(ContextSessionKey, Session{UserID: "operator", Scope: database.RBACScopeAssigned, Permissions: map[string]bool{permission: true}, PermissionScopes: map[string]string{permission: database.RBACScopeAssigned}})
				c.Next()
			})
			router.Use(RBACMiddleware(&database.DB{}))
			router.Handle(tc.method, tc.path, func(c *gin.Context) { c.Status(http.StatusNoContent) })
			w := httptest.NewRecorder()
			router.ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, nil))
			if w.Code != http.StatusForbidden {
				t.Fatalf("global mutation status = %d, want 403", w.Code)
			}
		})
	}
}

func TestAssignedScopeCannotReadGlobalRBACManagement(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, path := range []string{"/api/rbac/users", "/api/rbac/roles", "/api/rbac/resource-assignments", "/api/rbac/metadata"} {
		t.Run(path, func(t *testing.T) {
			permission := permissionForRequest(http.MethodGet, path)
			router := gin.New()
			router.Use(func(c *gin.Context) {
				c.Set(ContextSessionKey, Session{UserID: "operator", Scope: database.RBACScopeAssigned, Permissions: map[string]bool{permission: true}, PermissionScopes: map[string]string{permission: database.RBACScopeAssigned}})
				c.Next()
			})
			router.Use(RBACMiddleware(&database.DB{}))
			router.GET(path, func(c *gin.Context) { c.Status(http.StatusOK) })
			w := httptest.NewRecorder()
			router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
			if w.Code != http.StatusForbidden {
				t.Fatalf("global RBAC read status = %d, want 403", w.Code)
			}
		})
	}
}

func TestRBACMeRemainsAvailableToAssignedScope(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set(ContextSessionKey, Session{
			UserID: "operator", Scope: database.RBACScopeAssigned,
			Permissions: map[string]bool{"auth:self": true}, PermissionScopes: map[string]string{"auth:self": database.RBACScopeAssigned},
		})
		c.Next()
	})
	router.Use(RBACMiddleware(nil))
	router.GET("/api/rbac/me", func(c *gin.Context) { c.Status(http.StatusOK) })
	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/rbac/me", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("rbac/me status = %d, want 200: %s", w.Code, w.Body.String())
	}
}

func TestMITMPermissionMapping(t *testing.T) {
	cases := []struct {
		method string
		path   string
		want   string
	}{
		{http.MethodGet, "/api/mitm/status", "mitm:read"},
		{http.MethodHead, "/api/mitm/ca.crt", "mitm:read"},
		{http.MethodPost, "/api/mitm/status", "mitm:write"},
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

func TestFixProposalPermissionMapping(t *testing.T) {
	cases := []struct {
		method string
		path   string
		want   string
	}{
		{http.MethodGet, "/api/fix-proposals", "fix_proposal:read"},
		{http.MethodHead, "/api/fix-proposals/p1", "fix_proposal:read"},
		{http.MethodPost, "/api/fix-proposals/p1/approve", "fix_proposal:write"},
		{http.MethodPost, "/api/fix-proposals/p1/reject", "fix_proposal:write"},
		{http.MethodPost, "/api/traffic/ingest", "audit:write"},
		{http.MethodPost, "/api/traffic/ex-1/replay", "mcp:execute"},
		{http.MethodGet, "/api/hitl/turbo", "hitl:read"},
		{http.MethodHead, "/api/hitl/turbo", "hitl:read"},
		{http.MethodPut, "/api/hitl/turbo", "hitl:write"},
		{http.MethodGet, "/api/projects/p1/scope-gate", "project:read"},
		{http.MethodHead, "/api/projects/p1/scope-gate", "project:read"},
		{http.MethodPut, "/api/projects/p1/scope-gate", "project:write"},
		{http.MethodPost, "/api/projects/p1/scope-gate", "project:write"},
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
