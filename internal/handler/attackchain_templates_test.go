package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
	"kestrel/internal/database"
)

func TestListChainTemplates(t *testing.T) {
	h := NewAttackChainHandler(nil, nil, zap.NewNop())
	r := gin.New()
	r.GET("/templates", h.ListChainTemplates)

	// Full list.
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/templates", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("full list: %d %s", w.Code, w.Body.String())
	}
	var all struct {
		Templates []struct {
			ID string `json:"id"`
		} `json:"templates"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &all); err != nil {
		t.Fatal(err)
	}
	if len(all.Templates) == 0 {
		t.Fatal("expected built-in templates")
	}

	// Filtered to a specific finding class.
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/templates?type=CWE-89", nil))
	var filtered struct {
		Templates []struct {
			ID string `json:"id"`
		} `json:"templates"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &filtered); err != nil {
		t.Fatal(err)
	}
	if len(filtered.Templates) != 1 || filtered.Templates[0].ID != "sql-injection" {
		t.Fatalf("expected only sql-injection, got %+v", filtered.Templates)
	}
}

func TestApplyChainTemplateRejectsUnknownConversation(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "chain.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	h := NewAttackChainHandler(db, nil, zap.NewNop())
	r := gin.New()
	r.POST("/attack-chain/:conversationId/apply-template", h.ApplyChainTemplate)

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/attack-chain/does-not-exist/apply-template",
		strings.NewReader(`{"template_id":"sql-injection"}`))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown conversation, got %d %s", w.Code, w.Body.String())
	}
}
