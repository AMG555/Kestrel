package handler

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"kestrel/internal/database"
	"kestrel/internal/report"
	"kestrel/internal/security"
)

const badgeTestSecret = "kestrel-test-share-secret-key-32-bytes"

func newBadgeTestHandler(t *testing.T) (*ProjectHandler, *database.DB) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	db, err := database.NewDB(filepath.Join(t.TempDir(), "badge.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	h := NewProjectHandler(db, zap.NewNop())
	h.SetAuthManager(security.NewAuthManager(12, badgeTestSecret))
	return h, db
}

func TestRenderProjectBadgeFailsClosed(t *testing.T) {
	h, db := newBadgeTestHandler(t)
	defer db.Close()

	proj, err := db.CreateProject(&database.Project{Name: "Badge Project"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateVulnerability(&database.Vulnerability{
		ProjectID: proj.ID, Title: "Critical one", Severity: "critical", Status: "confirmed",
	}); err != nil {
		t.Fatal(err)
	}

	router := gin.New()
	router.GET("/badge/:project_id", h.RenderProjectBadge)

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/badge/"+proj.ID, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("badge status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "svg") {
		t.Fatalf("expected an SVG badge, got: %s", rec.Body.String())
	}

	// Fail closed: once the store cannot be read the badge must not render a
	// clean "0 findings" image.
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/badge/"+proj.ID, nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("badge status on a broken store = %d, want 503", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "svg") {
		t.Fatalf("a badge was rendered from an unreadable store: %s", rec.Body.String())
	}
}

// TestRenderProjectBadgeNeverClaimsCleanWhenUnrated pins that a finding whose
// severity is outside the closed vocabulary cannot be summarized away: the
// badge reports it as unrated instead of rendering the green zero state.
func TestRenderProjectBadgeNeverClaimsCleanWhenUnrated(t *testing.T) {
	h, db := newBadgeTestHandler(t)
	defer db.Close()

	proj, err := db.CreateProject(&database.Project{Name: "Unrated Project"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`
		INSERT INTO vulnerabilities (id, project_id, title, severity, status, created_at, updated_at)
		VALUES ('unrated-1', ?, 'Unrated finding', 'sev:critical', 'confirmed', datetime('now'), datetime('now'))`, proj.ID,
	); err != nil {
		t.Fatal(err)
	}

	router := gin.New()
	router.GET("/badge/:project_id", h.RenderProjectBadge)

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/badge/"+proj.ID, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("badge status = %d, body = %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if strings.Contains(body, "0 vulnerabilities") {
		t.Fatalf("badge claimed the project was clean while holding an unrated finding: %s", body)
	}
	if !strings.Contains(body, "unrated") {
		t.Fatalf("badge did not report the unrated finding: %s", body)
	}
}

// TestRenderPublicShareFailsClosedOnStoreError pins the deliverable-level
// invariant: a shared report whose supporting stores cannot be read must error
// rather than render an empty ("clean") assessment.
func TestRenderPublicShareFailsClosedOnStoreError(t *testing.T) {
	h, db := newBadgeTestHandler(t)
	defer db.Close()

	proj, err := db.CreateProject(&database.Project{Name: "Shared Project"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateVulnerability(&database.Vulnerability{
		ProjectID: proj.ID, Title: "High one", Severity: "high", Status: "confirmed",
	}); err != nil {
		t.Fatal(err)
	}

	token, tokenHash, err := report.CreateShareToken(proj.ID, time.Now().Add(time.Hour), []byte(badgeTestSecret))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.CreateReportShare(&database.ReportShare{
		ProjectID: proj.ID, TokenHash: tokenHash, ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	router := gin.New()
	router.GET("/r/:token", h.RenderPublicShare)

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/r/"+token, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("share status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "High one") {
		t.Fatalf("share did not include the finding: %s", rec.Body.String())
	}

	// Break only the findings store: the share lookup still succeeds, so the
	// handler must fail on the reading of the assessment, not fall through.
	if _, err := db.Exec(`DROP TABLE vulnerabilities`); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/r/"+token, nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("share status on a broken store = %d, want 500", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "No confirmed vulnerabilities") {
		t.Fatalf("an unreadable store rendered as a clean report: %s", rec.Body.String())
	}
}

// TestCreateSharePermalinkUnknownProjectIs404 pins that minting a share link for
// a project id that does not exist is a 404, not the raw 500 the foreign key
// would otherwise raise from the share insert.
func TestCreateSharePermalinkUnknownProjectIs404(t *testing.T) {
	h, db := newBadgeTestHandler(t)
	defer db.Close()

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Params = gin.Params{{Key: "id", Value: "no-such-project"}}
	c.Request = httptest.NewRequest(http.MethodPost, "/api/projects/no-such-project/share",
		strings.NewReader(`{"ttl_days":1}`))
	c.Request.Header.Set("Content-Type", "application/json")
	c.Set(security.ContextSessionKey, security.Session{UserID: "u1", Scope: database.RBACScopeAll})
	h.CreateSharePermalink(c)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown project status = %d, want 404: %s", rec.Code, rec.Body.String())
	}

	proj, err := db.CreateProject(&database.Project{Name: "Sharable"})
	if err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	c, _ = gin.CreateTestContext(rec)
	c.Params = gin.Params{{Key: "id", Value: proj.ID}}
	c.Request = httptest.NewRequest(http.MethodPost, "/api/projects/"+proj.ID+"/share",
		strings.NewReader(`{"ttl_days":1}`))
	c.Request.Header.Set("Content-Type", "application/json")
	c.Set(security.ContextSessionKey, security.Session{UserID: "u1", Scope: database.RBACScopeAll})
	h.CreateSharePermalink(c)
	if rec.Code != http.StatusOK {
		t.Fatalf("known project status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
}
