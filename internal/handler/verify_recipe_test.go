package handler

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"kestrel/internal/database"
	"kestrel/internal/verify"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

func TestVerifyFindingDerivesClassRecipeFromFindingMetadata(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, err := database.NewDB(filepath.Join(t.TempDir(), "verify-recipe.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		if r.URL.Query().Get("q") == "'" {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, "You have an error in your SQL syntax near '''")
			return
		}
		_, _ = io.WriteString(w, "ok")
	}))
	defer target.Close()

	vuln, err := db.CreateVulnerability(&database.Vulnerability{
		Title:    "SQL Injection in Product Search",
		Severity: "critical",
		Status:   "open",
		Type:     "CWE-89",
		Target:   target.URL + "/rest/products/search?q=1",
	})
	if err != nil {
		t.Fatal(err)
	}

	h := NewVulnerabilityHandler(db, zap.NewNop())
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPost, "/api/vulnerabilities/"+vuln.ID+"/verify", nil)
	c.Params = gin.Params{{Key: "id", Value: vuln.ID}}
	h.VerifyFinding(c)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Result verify.Result `json:"result"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v (%s)", err, rec.Body.String())
	}
	if body.Result.Verdict != verify.VerdictVerified || body.Result.Method != "differential" {
		t.Fatalf("verdict = %q method = %q evidence = %q", body.Result.Verdict, body.Result.Method, body.Result.Evidence)
	}

	latest, err := db.GetLatestVerification(vuln.ID)
	if err != nil || latest == nil {
		t.Fatalf("latest verification = %#v err=%v", latest, err)
	}
	if latest.Verdict != "verified" {
		t.Fatalf("persisted verdict = %q", latest.Verdict)
	}
	if !strings.Contains(latest.RecipeJSON, `"family":"sqli"`) {
		t.Fatalf("recipe was not class-aware: %s", latest.RecipeJSON)
	}
	if !strings.Contains(latest.RecipeJSON, "q={PAYLOAD}") {
		t.Fatalf("recipe did not target the recorded query parameter: %s", latest.RecipeJSON)
	}
}

func TestVerifyFindingRefusesFindingWithoutUsableTarget(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, err := database.NewDB(filepath.Join(t.TempDir(), "verify-no-target.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	vuln, err := db.CreateVulnerability(&database.Vulnerability{
		Title:    "Unusable verification target",
		Severity: "low",
		Status:   "open",
		Type:     "CWE-200",
		Target:   "not a url",
	})
	if err != nil {
		t.Fatal(err)
	}

	h := NewVulnerabilityHandler(db, zap.NewNop())
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPost, "/api/vulnerabilities/"+vuln.ID+"/verify", nil)
	c.Params = gin.Params{{Key: "id", Value: vuln.ID}}
	h.VerifyFinding(c)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400: %s", rec.Code, rec.Body.String())
	}
	if latest, err := db.GetLatestVerification(vuln.ID); err != nil || latest != nil {
		t.Fatalf("a refused verification was persisted: %#v err=%v", latest, err)
	}
}
