package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
	"kestrel/internal/database"
	"kestrel/internal/mcp"
)

// The dashboard read a table that no code writes, so a real assessment run
// reported "0 tool executions" next to its findings. The count and the seven-day
// trend must come from the executions the API itself serves.
func TestDashboardStatsCountsToolExecutions(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, err := database.NewDB(filepath.Join(t.TempDir(), "dashboard-stats.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	now := time.Now().UTC()
	for i := 0; i < 3; i++ {
		exec := &mcp.ToolExecution{
			ID:        "exec-" + string(rune('a'+i)),
			ToolName:  "http-framework-test",
			Status:    "completed",
			StartTime: now.Add(-time.Duration(i) * time.Minute),
			EndTime:   &now,
		}
		if err := db.SaveToolExecution(exec); err != nil {
			t.Fatal(err)
		}
	}

	h := &MonitorHandler{db: db, logger: zap.NewNop()}
	router := gin.New()
	router.GET("/api/dashboard/stats", h.GetDashboardStats)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/dashboard/stats", nil)
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body.String())
	}

	var body struct {
		ToolExecutions int `json:"tool_executions"`
		Trend          []struct {
			Day   string `json:"day"`
			Count int    `json:"count"`
		} `json:"tool_exec_trend"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.ToolExecutions != 3 {
		t.Fatalf("tool_executions = %d, want 3", body.ToolExecutions)
	}
	total := 0
	for _, d := range body.Trend {
		total += d.Count
	}
	if total != 3 {
		t.Fatalf("seven-day trend totals %d executions, want 3", total)
	}
}
