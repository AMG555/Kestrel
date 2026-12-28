package handler

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"kestrel/internal/budget"
	"kestrel/internal/database"
	"kestrel/internal/runbudget"
	"kestrel/internal/security"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

func budgetResumeContext(t *testing.T, body interface{}) (*gin.Context, *httptest.ResponseRecorder) {
	t.Helper()
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	payload, _ := json.Marshal(body)
	c.Request = httptest.NewRequest(http.MethodPost, "/api/system/budget/resume", bytes.NewReader(payload))
	c.Request.Header.Set("Content-Type", "application/json")
	return c, w
}

func TestResumeRunBudgetEndpoint(t *testing.T) {
	gin.SetMode(gin.TestMode)
	h := NewMonitorHandler(nil, nil, nil, zap.NewNop())

	// A live, paused run.
	g := budget.NewGuard(budget.Policy{LimitUSD: 1, Mode: budget.ModePause})
	if d := g.Observe(1, true); d != budget.DecisionPause {
		t.Fatalf("guard did not pause: %q", d)
	}
	unregister := runbudget.Register("conv-budget", g)
	defer unregister()

	c, w := budgetResumeContext(t, map[string]any{"run_id": "conv-budget", "limit_usd": 5})
	h.ResumeRunBudget(c)
	if w.Code != http.StatusOK {
		t.Fatalf("resume status = %d, want 200: %s", w.Code, w.Body.String())
	}
	var resp struct {
		Resumed bool            `json:"resumed"`
		Budget  runbudget.State `json:"budget"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v (%s)", err, w.Body.String())
	}
	if !resp.Resumed || resp.Budget.LimitUSD != 5 || resp.Budget.Paused {
		t.Fatalf("response = %+v, want resumed at limit 5", resp)
	}
	if g.Blocked() {
		t.Fatal("the guard should be unblocked after the resume")
	}
}

func TestResumeRunBudgetRejectsBadRequests(t *testing.T) {
	gin.SetMode(gin.TestMode)
	h := NewMonitorHandler(nil, nil, nil, zap.NewNop())

	cases := []struct {
		name string
		body any
		want int
	}{
		{"unknown run", map[string]any{"run_id": "nope", "limit_usd": 5}, http.StatusNotFound},
		{"missing run id", map[string]any{"limit_usd": 5}, http.StatusBadRequest},
		{"zero limit", map[string]any{"run_id": "x", "limit_usd": 0}, http.StatusBadRequest},
		{"negative limit", map[string]any{"run_id": "x", "limit_usd": -3}, http.StatusBadRequest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, w := budgetResumeContext(t, tc.body)
			h.ResumeRunBudget(c)
			if w.Code != tc.want {
				t.Fatalf("status = %d, want %d: %s", w.Code, tc.want, w.Body.String())
			}
		})
	}
}

func TestSystemStatusReportsPausedRuns(t *testing.T) {
	gin.SetMode(gin.TestMode)
	h := NewMonitorHandler(nil, nil, nil, zap.NewNop())

	g := budget.NewGuard(budget.Policy{LimitUSD: 2, Mode: budget.ModePause})
	g.Observe(2, true)
	unregister := runbudget.Register("conv-paused", g)
	defer unregister()

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/system/info", nil)
	c.Set(security.ContextSessionKey, security.Session{UserID: "admin", Scope: database.RBACScopeAll})
	h.GetSystemStatus(c)

	var body struct {
		Budget struct {
			PausedRuns []runbudget.State `json:"paused_runs"`
		} `json:"budget"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v (%s)", err, w.Body.String())
	}
	found := false
	for _, r := range body.Budget.PausedRuns {
		if r.RunID == "conv-paused" && r.Paused {
			found = true
		}
	}
	if !found {
		t.Fatalf("system info did not list the paused run: %s", w.Body.String())
	}
}
