package handler

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"kestrel/internal/audit"
	"kestrel/internal/autofix"
	"kestrel/internal/config"
	"kestrel/internal/database"
	"kestrel/internal/demoguard"
	"kestrel/internal/security"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

func newAutofixHandlerTest(t *testing.T, enabled bool) (*gin.Engine, *database.DB, *config.Config) {
	t.Helper()
	return newAutofixHandlerWithSession(t, enabled, &security.Session{
		UserID: "u-reviewer", Username: "alice", Permissions: map[string]bool{"fix_proposal:read": true, "fix_proposal:write": true},
		Scope: database.RBACScopeAll,
	})
}

func newAutofixHandlerWithSession(t *testing.T, enabled bool, session *security.Session) (*gin.Engine, *database.DB, *config.Config) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	demoguard.SetGlobal(nil)
	t.Cleanup(func() { demoguard.SetGlobal(nil) })
	db, err := database.NewDB(filepath.Join(t.TempDir(), "autofix-handler.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	cfg := &config.Config{}
	cfg.Autofix.Enabled = enabled
	cfg.Autofix.Root = t.TempDir()
	h := NewAutofixHandler(db, cfg, zap.NewNop())
	h.SetAudit(audit.NewService(db, cfg, zap.NewNop()))
	router := gin.New()
	router.Use(func(c *gin.Context) {
		if session != nil {
			c.Set(security.ContextSessionKey, *session)
		}
		c.Next()
	})
	router.GET("/fix-proposals", h.List)
	router.GET("/fix-proposals/:id", h.Get)
	router.POST("/fix-proposals/:id/approve", h.Approve)
	router.POST("/fix-proposals/:id/reject", h.Reject)
	return router, db, cfg
}

func seedFixProposal(t *testing.T, db *database.DB, id, status string) *database.FixProposal {
	t.Helper()
	p, err := db.CreateFixProposal(&database.FixProposal{
		ID:           id,
		Title:        "Proposal " + id,
		Summary:      "summary",
		Diff:         "--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-a\n+b\n",
		Files:        []autofix.FileChange{{Path: "a.txt", Action: "modify", NewSHA256: "hash", AddedLines: 1, RemovedLines: 1}},
		Verification: autofix.Verification{Status: "passed", Ran: true, CommandsRun: 1},
		CreatedBy:    "agent",
	})
	if err != nil {
		t.Fatal(err)
	}
	if status != "" && status != database.FixProposalStatusPending {
		if _, err := db.DecideFixProposal(t.Context(), id, status, "seed", "seed decision"); err != nil {
			t.Fatal(err)
		}
	}
	return p
}

func TestAutofixHandlerRefusesDisabledAndDemo(t *testing.T) {
	router, _, cfg := newAutofixHandlerTest(t, true)
	demoguard.SetGlobal(demoguard.New(demoguard.Config{Enabled: true}))
	resp := httptest.NewRecorder()
	router.ServeHTTP(resp, httptest.NewRequest(http.MethodGet, "/fix-proposals", nil))
	if resp.Code != http.StatusForbidden || !strings.Contains(resp.Body.String(), "demo") {
		t.Fatalf("demo refusal = %d %s", resp.Code, resp.Body.String())
	}
	demoguard.SetGlobal(nil)
	cfg.Autofix.Enabled = false
	resp = httptest.NewRecorder()
	router.ServeHTTP(resp, httptest.NewRequest(http.MethodGet, "/fix-proposals", nil))
	if resp.Code != http.StatusForbidden {
		t.Fatalf("disabled status = %d, want 403", resp.Code)
	}
	// nil db refuses cleanly.
	var nilHandler *AutofixHandler
	r2 := gin.New()
	r2.GET("/fix-proposals", nilHandler.List)
	resp = httptest.NewRecorder()
	r2.ServeHTTP(resp, httptest.NewRequest(http.MethodGet, "/fix-proposals", nil))
	if resp.Code != http.StatusServiceUnavailable {
		t.Fatalf("nil handler status = %d, want 503", resp.Code)
	}
}

func TestAutofixHandlerListGetPaginateAndFilter(t *testing.T) {
	router, db, _ := newAutofixHandlerTest(t, true)
	seedFixProposal(t, db, "p1", "")
	seedFixProposal(t, db, "p2", database.FixProposalStatusApproved)
	seedFixProposal(t, db, "p3", database.FixProposalStatusRejected)

	resp := httptest.NewRecorder()
	router.ServeHTTP(resp, httptest.NewRequest(http.MethodGet, "/fix-proposals?page=1&page_size=2", nil))
	if resp.Code != http.StatusOK {
		t.Fatalf("list status %d: %s", resp.Code, resp.Body.String())
	}
	var listing struct {
		Enabled      bool                    `json:"enabled"`
		ProposalOnly bool                    `json:"proposal_only"`
		Count        int                     `json:"count"`
		Total        int                     `json:"total"`
		Page         int                     `json:"page"`
		PageSize     int                     `json:"page_size"`
		TotalPages   int                     `json:"total_pages"`
		Proposals    []*database.FixProposal `json:"proposals"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &listing); err != nil {
		t.Fatal(err)
	}
	if !listing.Enabled || !listing.ProposalOnly || listing.Total != 3 || listing.Count != 2 || listing.TotalPages != 2 || listing.Page != 1 || listing.PageSize != 2 {
		t.Fatalf("listing metadata = %+v", listing)
	}
	if len(listing.Proposals) != 2 {
		t.Fatalf("proposals = %d, want 2", len(listing.Proposals))
	}

	resp = httptest.NewRecorder()
	router.ServeHTTP(resp, httptest.NewRequest(http.MethodGet, "/fix-proposals?status=pending", nil))
	var pending struct {
		Total     int                     `json:"total"`
		Proposals []*database.FixProposal `json:"proposals"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &pending); err != nil {
		t.Fatal(err)
	}
	if pending.Total != 1 || len(pending.Proposals) != 1 || pending.Proposals[0].ID != "p1" {
		t.Fatalf("pending filter = %+v", pending)
	}

	resp = httptest.NewRecorder()
	router.ServeHTTP(resp, httptest.NewRequest(http.MethodGet, "/fix-proposals?status=bogus", nil))
	if resp.Code != http.StatusBadRequest {
		t.Fatalf("bogus filter status = %d", resp.Code)
	}

	resp = httptest.NewRecorder()
	router.ServeHTTP(resp, httptest.NewRequest(http.MethodGet, "/fix-proposals/p2", nil))
	if resp.Code != http.StatusOK {
		t.Fatalf("get status %d: %s", resp.Code, resp.Body.String())
	}
	var got database.FixProposal
	if err := json.Unmarshal(resp.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.ID != "p2" || got.Status != database.FixProposalStatusApproved || got.Reviewer != "seed" {
		t.Fatalf("get proposal = %+v", got)
	}
	resp = httptest.NewRecorder()
	router.ServeHTTP(resp, httptest.NewRequest(http.MethodGet, "/fix-proposals/missing", nil))
	if resp.Code != http.StatusNotFound {
		t.Fatalf("missing get status = %d", resp.Code)
	}
}

func TestAutofixHandlerScopesProposalsToCreator(t *testing.T) {
	session := &security.Session{
		UserID: "u1", Username: "alice",
		Permissions: map[string]bool{"fix_proposal:read": true, "fix_proposal:write": true},
		Scope:       database.RBACScopeOwn,
	}
	router, db, _ := newAutofixHandlerWithSession(t, true, session)
	for _, owner := range []struct{ id, userID string }{
		{"p-u1", "u1"}, {"p-u2", "u2"}, {"p-legacy", ""},
	} {
		if _, err := db.CreateFixProposal(&database.FixProposal{
			ID:              owner.id,
			Title:           "Proposal " + owner.id,
			Diff:            "--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-a\n+b\n",
			CreatedBy:       "agent",
			CreatedByUserID: owner.userID,
		}); err != nil {
			t.Fatal(err)
		}
	}

	resp := httptest.NewRecorder()
	router.ServeHTTP(resp, httptest.NewRequest(http.MethodGet, "/fix-proposals", nil))
	if resp.Code != http.StatusOK {
		t.Fatalf("list status %d: %s", resp.Code, resp.Body.String())
	}
	var listing struct {
		Total     int                     `json:"total"`
		Proposals []*database.FixProposal `json:"proposals"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &listing); err != nil {
		t.Fatal(err)
	}
	if listing.Total != 1 || len(listing.Proposals) != 1 || listing.Proposals[0].ID != "p-u1" {
		t.Fatalf("scoped listing = %+v", listing)
	}

	for _, tc := range []struct {
		id   string
		want int
	}{
		{"p-u1", http.StatusOK},
		{"p-u2", http.StatusNotFound},
		{"p-legacy", http.StatusNotFound},
	} {
		resp = httptest.NewRecorder()
		router.ServeHTTP(resp, httptest.NewRequest(http.MethodGet, "/fix-proposals/"+tc.id, nil))
		if resp.Code != tc.want {
			t.Fatalf("get %s status = %d, want %d", tc.id, resp.Code, tc.want)
		}
	}

	resp = httptest.NewRecorder()
	router.ServeHTTP(resp, httptest.NewRequest(http.MethodPost, "/fix-proposals/p-u2/approve", nil))
	if resp.Code != http.StatusNotFound {
		t.Fatalf("foreign approve status = %d, want 404", resp.Code)
	}
	resp = httptest.NewRecorder()
	router.ServeHTTP(resp, httptest.NewRequest(http.MethodPost, "/fix-proposals/p-legacy/reject", nil))
	if resp.Code != http.StatusNotFound {
		t.Fatalf("legacy reject status = %d, want 404", resp.Code)
	}
	if p, _ := db.GetFixProposal(t.Context(), "p-u2"); p == nil || p.Status != database.FixProposalStatusPending {
		t.Fatalf("foreign proposal was decided: %+v", p)
	}

	resp = httptest.NewRecorder()
	router.ServeHTTP(resp, httptest.NewRequest(http.MethodPost, "/fix-proposals/p-u1/approve", nil))
	if resp.Code != http.StatusOK {
		t.Fatalf("own approve status = %d: %s", resp.Code, resp.Body.String())
	}

	noSessionRouter, _, _ := newAutofixHandlerWithSession(t, true, nil)
	resp = httptest.NewRecorder()
	noSessionRouter.ServeHTTP(resp, httptest.NewRequest(http.MethodGet, "/fix-proposals", nil))
	if resp.Code != http.StatusOK {
		t.Fatalf("no-session list status = %d", resp.Code)
	}
	var empty struct {
		Total     int                     `json:"total"`
		Proposals []*database.FixProposal `json:"proposals"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &empty); err != nil {
		t.Fatal(err)
	}
	if empty.Total != 0 || len(empty.Proposals) != 0 {
		t.Fatalf("no-session listing leaked proposals: %+v", empty)
	}
	resp = httptest.NewRecorder()
	noSessionRouter.ServeHTTP(resp, httptest.NewRequest(http.MethodGet, "/fix-proposals/p-u1", nil))
	if resp.Code != http.StatusNotFound {
		t.Fatalf("no-session get status = %d, want 404", resp.Code)
	}
}

func TestAutofixHandlerDecisionsRecordAuditWithoutApplying(t *testing.T) {
	router, db, _ := newAutofixHandlerTest(t, true)
	seedFixProposal(t, db, "p-approve", "")
	seedFixProposal(t, db, "p-reject", "")
	seedFixProposal(t, db, "p-done", database.FixProposalStatusApproved)

	body := bytes.NewBufferString(`{"reviewer":"mallory","comment":"ok token=supersecret123"}`)
	resp := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/fix-proposals/p-approve/approve", body)
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("approve status %d: %s", resp.Code, resp.Body.String())
	}
	var out struct {
		Proposal          *database.FixProposal `json:"proposal"`
		ProposalOnly      bool                  `json:"proposal_only"`
		Applied           bool                  `json:"applied"`
		SourceTreeMutated bool                  `json:"source_tree_mutated"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if !out.ProposalOnly || out.Applied || out.SourceTreeMutated || out.Proposal.Status != database.FixProposalStatusApproved {
		t.Fatalf("approve response = %+v", out)
	}
	if out.Proposal.Reviewer != "alice" {
		t.Fatalf("reviewer should come from authenticated session, got %q", out.Proposal.Reviewer)
	}
	if strings.Contains(out.Proposal.ReviewComment, "supersecret123") {
		t.Fatalf("audit/comment leaked secret: %q", out.Proposal.ReviewComment)
	}
	if strings.Contains(resp.Body.String(), "supersecret123") {
		t.Fatalf("response leaked secret: %s", resp.Body.String())
	}
	if out.Proposal.ReviewedAt == nil {
		t.Fatal("reviewed_at missing")
	}

	resp = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/fix-proposals/p-reject/reject", nil)
	router.ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("reject status %d: %s", resp.Code, resp.Body.String())
	}
	if p, _ := db.GetFixProposal(t.Context(), "p-reject"); p.Status != database.FixProposalStatusRejected {
		t.Fatalf("reject did not persist: %+v", p)
	}

	resp = httptest.NewRecorder()
	router.ServeHTTP(resp, httptest.NewRequest(http.MethodPost, "/fix-proposals/p-done/approve", nil))
	if resp.Code != http.StatusConflict {
		t.Fatalf("second decision status = %d, want 409", resp.Code)
	}
	resp = httptest.NewRecorder()
	router.ServeHTTP(resp, httptest.NewRequest(http.MethodPost, "/fix-proposals/missing/approve", nil))
	if resp.Code != http.StatusNotFound {
		t.Fatalf("missing decision status = %d, want 404", resp.Code)
	}
	resp = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/fix-proposals/p-reject/approve", bytes.NewBufferString("{bad"))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(resp, req)
	if resp.Code != http.StatusBadRequest {
		t.Fatalf("bad payload status = %d, want 400", resp.Code)
	}

	logs, err := db.ListAuditLogs(database.ListAuditLogsFilter{Category: "fix_proposal", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) < 2 {
		t.Fatalf("expected audit rows for decisions, got %d", len(logs))
	}
	actions := map[string]bool{}
	for _, row := range logs {
		actions[row.Action] = true
		if row.ResourceType != "fix_proposal" {
			t.Fatalf("audit resource type = %q", row.ResourceType)
		}
		if strings.Contains(row.Message, "applied") && !strings.Contains(row.Message, "nothing applied") {
			t.Fatalf("audit message suggests applied: %q", row.Message)
		}
	}
	if !actions["approve"] || !actions["reject"] {
		t.Fatalf("audit actions = %v", actions)
	}
}
