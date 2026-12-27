package handler

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"kestrel/internal/database"
	"kestrel/internal/report"
	"kestrel/internal/security"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

func sessionRouter(session security.Session, register func(*gin.RouterGroup)) *gin.Engine {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	group := router.Group("/api")
	group.Use(func(c *gin.Context) {
		c.Set(security.ContextSessionKey, session)
		c.Next()
	})
	register(group)
	return router
}

func TestExportAndSuppressionHandlersEnforceFindingRBAC(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, err := database.NewDB(filepath.Join(t.TempDir(), "handler-rbac.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	user, err := db.CreateRBACUser("assigned-analyst", "Assigned Analyst", "hash", true, nil)
	if err != nil {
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
	if err := db.AssignResourceToUser(user.ID, "project", projectA.ID); err != nil {
		t.Fatal(err)
	}

	vulnA, err := db.CreateVulnerability(&database.Vulnerability{
		ProjectID: projectA.ID, Title: "ALPHA-ONLY-FINDING", Severity: "high", Status: "confirmed",
		Target: "https://a.example.test/", Type: "xss",
	})
	if err != nil {
		t.Fatal(err)
	}
	vulnB, err := db.CreateVulnerability(&database.Vulnerability{
		ProjectID: projectB.ID, Title: "BETA-ONLY-FINDING", Severity: "critical", Status: "confirmed",
		Target: "https://b.example.test/", Type: "sqli",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.SuppressFinding(&database.FindingSuppression{
		Fingerprint: report.FindingFingerprint(vulnA), ProjectID: projectA.ID, Reason: "known false positive A", Actor: "analyst",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SuppressFinding(&database.FindingSuppression{
		Fingerprint: vulnB.Fingerprint, ProjectID: projectB.ID, Reason: "known false positive B", Actor: "analyst",
	}); err != nil {
		t.Fatal(err)
	}

	vh := NewVulnerabilityHandler(db, zap.NewNop())
	assigned := security.Session{
		UserID:   user.ID,
		Username: "assigned-analyst",
		Scope:    database.RBACScopeAssigned,
	}
	router := sessionRouter(assigned, func(group *gin.RouterGroup) {
		group.GET("/vulnerabilities/export/sarif", vh.ExportSARIF)
		group.GET("/vulnerabilities/export/report", vh.ExportReportJSON)
		group.GET("/vulnerabilities/suppressions", vh.ListFindingSuppressions)
		group.POST("/vulnerabilities/:id/suppress", vh.SuppressFinding)
		group.DELETE("/vulnerabilities/:id/suppress", vh.UnsuppressFinding)
	})

	// Exports must not disclose or scope to a project the caller cannot access.
	for _, path := range []string{
		"/api/vulnerabilities/export/sarif?project_id=" + projectB.ID,
		"/api/vulnerabilities/export/report?project_id=" + projectB.ID,
		"/api/vulnerabilities/suppressions?project_id=" + projectB.ID,
	} {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusForbidden {
			t.Fatalf("GET %s = %d, want 403: %s", path, rec.Code, rec.Body.String())
		}
	}

	// Exports without a project filter include only visible findings and suppressions.
	for _, path := range []string{
		"/api/vulnerabilities/export/sarif",
		"/api/vulnerabilities/export/report",
	} {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d: %s", path, rec.Code, rec.Body.String())
		}
		body := rec.Body.String()
		if !strings.Contains(body, "ALPHA-ONLY-FINDING") {
			t.Fatalf("GET %s omitted accessible finding: %s", path, body)
		}
		if strings.Contains(body, "BETA-ONLY-FINDING") || strings.Contains(body, "known false positive B") {
			t.Fatalf("GET %s leaked inaccessible finding/suppression: %s", path, body)
		}
	}

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/vulnerabilities/suppressions", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("suppressions list = %d %s", rec.Code, rec.Body.String())
	}
	var listResp struct {
		Suppressions []*database.FindingSuppression `json:"suppressions"`
		Total        int                            `json:"total"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	if listResp.Total != 1 || len(listResp.Suppressions) != 1 || listResp.Suppressions[0].ProjectID != projectA.ID {
		t.Fatalf("visible suppressions = %#v, total=%d", listResp.Suppressions, listResp.Total)
	}

	// Suppressing an inaccessible finding fails closed, with or without a project override.
	suppress := func(id, body, query string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/vulnerabilities/"+id+"/suppress"+query, bytes.NewBufferString(body))
		req.Header.Set("Content-Type", "application/json")
		router.ServeHTTP(rec, req)
		return rec
	}
	if rec := suppress(vulnB.ID, `{"reason":"should not persist"}`, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("suppress inaccessible finding = %d %s", rec.Code, rec.Body.String())
	}
	if rec := suppress(vulnA.ID, `{"reason":"override"}`, ""); rec.Code != http.StatusOK {
		t.Fatalf("suppress accessible finding = %d %s", rec.Code, rec.Body.String())
	}
	if rec := suppress(vulnA.ID, `{"reason":"cross project","project_id":"`+projectB.ID+`"}`, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("suppress with foreign project override = %d %s", rec.Code, rec.Body.String())
	}
	// Cross-project override must not mutate the stored suppression.
	suppA, err := db.ListSuppressions(projectA.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(suppA) != 1 || suppA[0].Reason != "override" {
		t.Fatalf("stored suppression after foreign override = %#v", suppA)
	}

	unsuppress := func(id, query string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodDelete, "/api/vulnerabilities/"+id+"/suppress"+query, nil)
		router.ServeHTTP(rec, req)
		return rec
	}
	if rec := unsuppress(vulnB.ID, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("unsuppress inaccessible finding = %d %s", rec.Code, rec.Body.String())
	}
	if rec := unsuppress(vulnA.ID, "?project_id="+projectB.ID); rec.Code != http.StatusForbidden {
		t.Fatalf("unsuppress with foreign project override = %d %s", rec.Code, rec.Body.String())
	}
	if rec := unsuppress(vulnA.ID, ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"removed":true`) {
		t.Fatalf("unsuppress accessible finding = %d %s", rec.Code, rec.Body.String())
	}
}

func TestAssetCoverageRequiresProjectAccess(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, err := database.NewDB(filepath.Join(t.TempDir(), "coverage-rbac.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	user, err := db.CreateRBACUser("coverage-user", "Coverage User", "hash", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	allowed, err := db.CreateProject(&database.Project{Name: "Allowed"})
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := db.CreateProject(&database.Project{Name: "Foreign"})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AssignResourceToUser(user.ID, "project", allowed.ID); err != nil {
		t.Fatal(err)
	}

	ah := NewAssetHandler(db, zap.NewNop())

	// Missing session fails closed even if a project matches.
	noSession := gin.New()
	noSession.GET("/api/assets/coverage", ah.Coverage)
	rec := httptest.NewRecorder()
	noSession.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/assets/coverage?project_id="+allowed.ID, nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("coverage without session = %d %s", rec.Code, rec.Body.String())
	}

	assigned := security.Session{UserID: user.ID, Username: "coverage-user", Scope: database.RBACScopeAssigned}
	router := sessionRouter(assigned, func(group *gin.RouterGroup) {
		group.GET("/assets/coverage", ah.Coverage)
	})

	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/assets/coverage", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("coverage without project_id = %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/assets/coverage?project_id="+foreign.ID, nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("coverage for foreign project = %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/assets/coverage?project_id="+allowed.ID, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("coverage for assigned project = %d %s", rec.Code, rec.Body.String())
	}
}
