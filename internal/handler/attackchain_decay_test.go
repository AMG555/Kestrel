package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"kestrel/internal/database"
	"kestrel/internal/decay"
)

// TestApplyChainTemplateAttachesEdgeFreshness proves the age signal is wired
// through the HTTP response: with decay configured, a served chain carries one
// freshness record per timed edge, and the edges themselves are unchanged.
func TestApplyChainTemplateAttachesEdgeFreshness(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "chain.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	conv, err := db.CreateConversation("chain", database.ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}

	h := NewAttackChainHandler(db, nil, zap.NewNop())
	h.SetRelevancePolicy(decay.Policy{
		Enabled:    true,
		HalfLife:   90 * 24 * time.Hour,
		StaleAfter: 180 * 24 * time.Hour,
	})
	r := gin.New()
	r.POST("/attack-chain/:conversationId/apply-template", h.ApplyChainTemplate)

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/attack-chain/"+conv.ID+"/apply-template",
		strings.NewReader(`{"template_id":"sql-injection"}`))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("apply-template: %d %s", w.Code, w.Body.String())
	}

	var body struct {
		Edges []struct {
			ID     string `json:"id"`
			Weight int    `json:"weight"`
		} `json:"edges"`
		EdgeFreshness []struct {
			EdgeID  string `json:"edge_id"`
			Percent int    `json:"relevance_percent"`
			Stale   bool   `json:"stale"`
		} `json:"edge_freshness"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode chain: %v", err)
	}
	if len(body.Edges) == 0 {
		t.Fatal("template produced no edges")
	}
	if len(body.EdgeFreshness) != len(body.Edges) {
		t.Fatalf("edge_freshness (%d) does not match edges (%d)", len(body.EdgeFreshness), len(body.Edges))
	}
	annotated := map[string]bool{}
	for _, f := range body.EdgeFreshness {
		annotated[f.EdgeID] = true
		if f.Stale {
			t.Fatalf("a freshly written edge must not be stale: %+v", f)
		}
		if f.Percent != 100 {
			t.Fatalf("a freshly written edge should score 100: %+v", f)
		}
	}
	for _, e := range body.Edges {
		if !annotated[e.ID] {
			t.Fatalf("edge %s has no freshness record", e.ID)
		}
	}
}
