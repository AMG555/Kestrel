package handler

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kestrel/internal/config"
	"kestrel/internal/database"
	"kestrel/internal/mcp"
	"kestrel/internal/security"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

func externalMCPRouterWithSession(router *gin.Engine, h *ExternalMCPHandler, session security.Session, prefix string) {
	group := router.Group(prefix)
	group.Use(func(c *gin.Context) {
		c.Set(security.ContextSessionKey, session)
		c.Next()
	})
	group.GET("/external-mcp/:name", h.GetExternalMCP)
	group.GET("/external-mcp", h.GetExternalMCPs)
	group.PUT("/external-mcp/:name", h.AddOrUpdateExternalMCP)
	group.POST("/external-mcp/:name/start", h.StartExternalMCP)
}

func externalMCPRouterWithPermission(router *gin.Engine, h *ExternalMCPHandler, canWrite bool, prefix string) {
	externalMCPRouterWithSession(router, h, security.Session{
		UserID:      "reader",
		Username:    "reader",
		Scope:       database.RBACScopeAssigned,
		Permissions: map[string]bool{"mcp:read": true, "mcp:write": canWrite},
	}, prefix)
}

func TestExternalMCPResponseRedactsCredentialsForReadOnlyCallers(t *testing.T) {
	gin.SetMode(gin.TestMode)
	manager := mcp.NewExternalMCPManager(zap.NewNop())
	t.Cleanup(manager.StopAll)
	cfg := &config.Config{}
	h := NewExternalMCPHandler(manager, cfg, "", zap.NewNop())

	const secret = "SUPERSECRETVALUE"
	manager.AddOrUpdateConfig("cred-server", config.ExternalMCPServerConfig{
		Type:              "http",
		URL:               "https://user:" + secret + "@mcp.example.test/mcp?token=" + secret + "#" + secret,
		Args:              []string{"--token", secret},
		Env:               map[string]string{"API_KEY": secret},
		Headers:           map[string]string{"Authorization": "Bearer " + secret},
		ExternalMCPEnable: false,
	})

	readRouter := gin.New()
	externalMCPRouterWithPermission(readRouter, h, false, "/api")
	rec := httptest.NewRecorder()
	readRouter.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/external-mcp/cred-server", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("read-only GET = %d %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if strings.Contains(body, secret) {
		t.Fatalf("read-only response leaked credential: %s", body)
	}
	var redacted ExternalMCPResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &redacted); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(redacted.Config.URL, "mcp.example.test/mcp") {
		t.Fatalf("redacted URL lost endpoint identity: %q", redacted.Config.URL)
	}
	if !strings.Contains(redacted.Config.URL, "%2A%2A%2A") && !strings.Contains(redacted.Config.URL, "***") {
		t.Fatalf("redacted URL did not mask credentials: %q", redacted.Config.URL)
	}
	if len(redacted.Config.Args) != 2 || redacted.Config.Args[0] != "***" || redacted.Config.Args[1] != "***" {
		t.Fatalf("args not redacted: %#v", redacted.Config.Args)
	}
	if redacted.Config.Env["API_KEY"] != "***" || redacted.Config.Headers["Authorization"] != "***" {
		t.Fatalf("env/headers not redacted: env=%#v headers=%#v", redacted.Config.Env, redacted.Config.Headers)
	}

	// List endpoint must apply the same redaction.
	listRec := httptest.NewRecorder()
	readRouter.ServeHTTP(listRec, httptest.NewRequest(http.MethodGet, "/api/external-mcp", nil))
	if listRec.Code != http.StatusOK || strings.Contains(listRec.Body.String(), secret) {
		t.Fatalf("read-only list = %d %s", listRec.Code, listRec.Body.String())
	}

	// An assigned-scope mcp:write grant does not authorize raw config
	// disclosure; config mutations are process-global and require all scope.
	writeRouter := gin.New()
	externalMCPRouterWithSession(writeRouter, h, security.Session{
		UserID:      "scoped-writer",
		Username:    "scoped-writer",
		Scope:       database.RBACScopeAssigned,
		Permissions: map[string]bool{"mcp:read": true, "mcp:write": true},
		PermissionScopes: map[string]string{
			"mcp:read":  database.RBACScopeAssigned,
			"mcp:write": database.RBACScopeAssigned,
		},
	}, "/api")
	writeRec := httptest.NewRecorder()
	writeRouter.ServeHTTP(writeRec, httptest.NewRequest(http.MethodGet, "/api/external-mcp/cred-server", nil))
	if writeRec.Code != http.StatusOK || strings.Contains(writeRec.Body.String(), secret) {
		t.Fatalf("assigned-scope writer GET = %d %s", writeRec.Code, writeRec.Body.String())
	}
	writeListRec := httptest.NewRecorder()
	writeRouter.ServeHTTP(writeListRec, httptest.NewRequest(http.MethodGet, "/api/external-mcp", nil))
	if writeListRec.Code != http.StatusOK || strings.Contains(writeListRec.Body.String(), secret) {
		t.Fatalf("assigned-scope writer list = %d %s", writeListRec.Code, writeListRec.Body.String())
	}

	// A global mcp:write grant still sees the raw stored values even when the
	// current read route is authorized by an assigned-scope mcp:read grant.
	globalRouter := gin.New()
	externalMCPRouterWithSession(globalRouter, h, security.Session{
		UserID:   "global-writer",
		Username: "global-writer",
		Scope:    database.RBACScopeAssigned,
		Permissions: map[string]bool{
			"mcp:read":  true,
			"mcp:write": true,
		},
		PermissionScopes: map[string]string{
			"mcp:read":  database.RBACScopeAssigned,
			"mcp:write": database.RBACScopeAll,
		},
	}, "/api")
	globalRec := httptest.NewRecorder()
	globalRouter.ServeHTTP(globalRec, httptest.NewRequest(http.MethodGet, "/api/external-mcp/cred-server", nil))
	if globalRec.Code != http.StatusOK || !strings.Contains(globalRec.Body.String(), secret) {
		t.Fatalf("global writer GET = %d %s", globalRec.Code, globalRec.Body.String())
	}
	globalListRec := httptest.NewRecorder()
	globalRouter.ServeHTTP(globalListRec, httptest.NewRequest(http.MethodGet, "/api/external-mcp", nil))
	if globalListRec.Code != http.StatusOK || !strings.Contains(globalListRec.Body.String(), secret) {
		t.Fatalf("global writer list = %d %s", globalListRec.Code, globalListRec.Body.String())
	}

	// A session whose broad Scope is all but whose mcp:write grant is scoped
	// must not inherit raw visibility from the unrelated permission.
	mixedRouter := gin.New()
	externalMCPRouterWithSession(mixedRouter, h, security.Session{
		UserID:      "mixed-writer",
		Username:    "mixed-writer",
		Scope:       database.RBACScopeAll,
		Permissions: map[string]bool{"mcp:read": true, "mcp:write": true},
		PermissionScopes: map[string]string{
			"mcp:write": database.RBACScopeAssigned,
		},
	}, "/api")
	mixedRec := httptest.NewRecorder()
	mixedRouter.ServeHTTP(mixedRec, httptest.NewRequest(http.MethodGet, "/api/external-mcp/cred-server", nil))
	if mixedRec.Code != http.StatusOK || strings.Contains(mixedRec.Body.String(), secret) {
		t.Fatalf("mixed-scope writer GET = %d %s", mixedRec.Code, mixedRec.Body.String())
	}

	// Direct handler calls without a bound session fail closed to redaction.
	noSessionRouter := gin.New()
	noSessionRouter.GET("/api/external-mcp/:name", h.GetExternalMCP)
	noSessionRec := httptest.NewRecorder()
	noSessionRouter.ServeHTTP(noSessionRec, httptest.NewRequest(http.MethodGet, "/api/external-mcp/cred-server", nil))
	if noSessionRec.Code != http.StatusOK || strings.Contains(noSessionRec.Body.String(), secret) {
		t.Fatalf("missing-session GET = %d %s", noSessionRec.Code, noSessionRec.Body.String())
	}
}

func TestExternalMCPHandlerPreservesPlaceholdersOnSave(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Setenv("KESTREL_EXT_MCP_API_KEY", "expanded-secret-value")
	router, handler, configPath := setupTestRouter()
	defer cleanupTestConfig(configPath)

	writeRouter := gin.New()
	externalMCPRouterWithPermission(writeRouter, handler, true, "/api")

	payload := `{"config":{"type":"http","url":"https://mcp.example.test/mcp?token=${KESTREL_EXT_MCP_API_KEY}","headers":{"Authorization":"Bearer ${KESTREL_EXT_MCP_API_KEY}"},"env":{"API_KEY":"${KESTREL_EXT_MCP_API_KEY}"},"args":["--token","${KESTREL_EXT_MCP_API_KEY}"],"external_mcp_enable":false}}`
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPut, "/api/external-mcp/placeholder", bytes.NewBufferString(payload))
	req.Header.Set("Content-Type", "application/json")
	writeRouter.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT = %d %s", rec.Code, rec.Body.String())
	}

	stored := handler.manager.GetConfigs()["placeholder"]
	if stored.URL != "https://mcp.example.test/mcp?token=${KESTREL_EXT_MCP_API_KEY}" {
		t.Fatalf("stored URL = %q", stored.URL)
	}
	if stored.Env["API_KEY"] != "${KESTREL_EXT_MCP_API_KEY}" || stored.Headers["Authorization"] != "Bearer ${KESTREL_EXT_MCP_API_KEY}" {
		t.Fatalf("stored env/headers = %#v / %#v", stored.Env, stored.Headers)
	}
	if len(stored.Args) != 2 || stored.Args[1] != "${KESTREL_EXT_MCP_API_KEY}" {
		t.Fatalf("stored args = %#v", stored.Args)
	}
	raw, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if !strings.Contains(text, "${KESTREL_EXT_MCP_API_KEY}") {
		t.Fatalf("saved config lost placeholder: %s", text)
	}
	if strings.Contains(text, "expanded-secret-value") {
		t.Fatalf("saved config leaked expanded secret: %s", text)
	}
	// The test router registered an unwrapped GET handler; use the store and file above.
	_ = router
}

func TestStartExternalMCPValidatesAndRollsBack(t *testing.T) {
	gin.SetMode(gin.TestMode)
	_, handler, configPath := setupTestRouter()
	defer cleanupTestConfig(configPath)
	router := gin.New()
	externalMCPRouterWithPermission(router, handler, true, "/api")

	// Unknown server: 404, no config created.
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/external-mcp/missing/start", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing start = %d %s", rec.Code, rec.Body.String())
	}
	if _, exists := handler.manager.GetConfigs()["missing"]; exists {
		t.Fatal("unknown start created a manager config")
	}

	// Invalid config: 400 before mutation.
	if err := handler.manager.AddOrUpdateConfig("invalid", config.ExternalMCPServerConfig{ExternalMCPEnable: false}); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/external-mcp/invalid/start", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid start = %d %s", rec.Code, rec.Body.String())
	}
	if got := handler.manager.GetConfigs()["invalid"]; got.ExternalMCPEnable {
		t.Fatalf("invalid start mutated manager config: %#v", got)
	}

	// Save failure: 500 and in-memory enable flag rolled back.
	if err := handler.manager.AddOrUpdateConfig("rollback", config.ExternalMCPServerConfig{
		Command:           "python3",
		ExternalMCPEnable: false,
	}); err != nil {
		t.Fatal(err)
	}
	origPath := handler.configPath
	handler.configPath = filepath.Join(t.TempDir(), "missing-dir", "config.yaml")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/external-mcp/rollback/start", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("save-failure start = %d %s", rec.Code, rec.Body.String())
	}
	if got, exists := handler.config.ExternalMCP.Servers["rollback"]; exists && got.ExternalMCPEnable {
		t.Fatalf("failed start left in-memory config enabled: %#v", got)
	}
	handler.configPath = origPath
}
