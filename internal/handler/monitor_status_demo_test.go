package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"kestrel/internal/demoguard"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

func TestSystemStatusDemoReturnsSafeSubset(t *testing.T) {
	gin.SetMode(gin.TestMode)
	previous := demoguard.Global()
	demoguard.SetGlobal(demoguard.New(demoguard.Config{
		Enabled:         true,
		Channel:         "demo-channel",
		PerIPPerHour:    1,
		GlobalPerHour:   1,
		MaxConcurrent:   1,
		MaxMessageChars: 200,
	}))
	t.Cleanup(func() { demoguard.SetGlobal(previous) })

	h := NewMonitorHandler(nil, nil, nil, zap.NewNop())
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/monitor/status", nil)
	h.GetSystemStatus(c)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	raw := rec.Body.String()
	for _, forbidden := range []string{
		`"database"`, `"provider"`, `"budget"`, `"go_version"`, `"memory"`,
		`"os"`, `"arch"`, `"users"`, `"projects"`, `"audit_logs"`,
		`"paused_runs"`, `"recent_failures"`, `"quota_pause_seconds"`,
	} {
		if strings.Contains(raw, forbidden) {
			t.Fatalf("demo status leaked %s: %s", forbidden, raw)
		}
	}

	var body struct {
		Status string `json:"status"`
		Demo   bool   `json:"demo"`
		System struct {
			UptimeSecs *int64 `json:"uptime_secs"`
		} `json:"system"`
		Tools struct {
			RegisteredCount *int `json:"registered_count"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v (%s)", err, raw)
	}
	if body.Status != "healthy" || !body.Demo {
		t.Fatalf("status=%q demo=%v", body.Status, body.Demo)
	}
	if body.System.UptimeSecs == nil || body.Tools.RegisteredCount == nil {
		t.Fatalf("demo-safe fields missing: %s", raw)
	}
}
