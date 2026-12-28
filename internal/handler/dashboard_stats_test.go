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
	"kestrel/internal/security"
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
	router.Use(func(c *gin.Context) {
		c.Set(security.ContextSessionKey, security.Session{UserID: "admin", Scope: database.RBACScopeAll})
		c.Next()
	})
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

func TestSystemStatusScopesCountsAndGlobalDiagnostics(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, err := database.NewDB(filepath.Join(t.TempDir(), "system-status-scoped.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	p1, err := db.CreateProject(&database.Project{Name: "p1"})
	if err != nil {
		t.Fatal(err)
	}
	p2, err := db.CreateProject(&database.Project{Name: "p2"})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetResourceOwner("project", p1.ID, "u1"); err != nil {
		t.Fatal(err)
	}
	if err := db.SetResourceOwner("project", p2.ID, "u2"); err != nil {
		t.Fatal(err)
	}
	c1, err := db.CreateConversation("c1", database.ConversationCreateMeta{ProjectID: p1.ID})
	if err != nil {
		t.Fatal(err)
	}
	c2, err := db.CreateConversation("c2", database.ConversationCreateMeta{ProjectID: p2.ID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.UpsertAssets([]*database.Asset{{IP: "192.0.2.1", Port: 443, Protocol: "https"}}, "u1"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.UpsertAssets([]*database.Asset{{IP: "192.0.2.2", Port: 443, Protocol: "https"}}, "u2"); err != nil {
		t.Fatal(err)
	}
	for _, seed := range []struct {
		conversationID string
		title          string
		target         string
		owner          string
	}{
		{c1.ID, "u1 finding", "192.0.2.1", "u1"},
		{c2.ID, "u2 finding", "192.0.2.2", "u2"},
	} {
		v, err := db.CreateVulnerability(&database.Vulnerability{
			ConversationID: seed.conversationID, Title: seed.title, Severity: "high", Status: "open", Target: seed.target,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := db.SetResourceOwner("vulnerability", v.ID, seed.owner); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC()
	for _, exec := range []*mcp.ToolExecution{
		{ID: "exec-u1", ToolName: "probe", Status: "completed", StartTime: now, OwnerUserID: "u1", ConversationID: c1.ID},
		{ID: "exec-u2", ToolName: "probe", Status: "completed", StartTime: now, OwnerUserID: "u2", ConversationID: c2.ID},
	} {
		if err := db.SaveToolExecution(exec); err != nil {
			t.Fatal(err)
		}
	}

	h := &MonitorHandler{db: db, logger: zap.NewNop()}
	cases := []struct {
		name    string
		session *security.Session
		all     bool
		want    map[string]int
	}{
		{
			name:    "assigned sees only accessible counts",
			session: &security.Session{UserID: "u1", Scope: database.RBACScopeAssigned},
			want:    map[string]int{"projects": 1, "assets": 1, "vulnerabilities": 1, "sessions": 1, "tool_executions": 1},
		},
		{
			name:    "missing session fails closed",
			session: nil,
			want:    map[string]int{"projects": 0, "assets": 0, "vulnerabilities": 0, "sessions": 0, "tool_executions": 0},
		},
		{
			name:    "all scope sees every count and global diagnostics",
			session: &security.Session{UserID: "admin", Scope: database.RBACScopeAll},
			all:     true,
			want:    map[string]int{"projects": 2, "assets": 2, "vulnerabilities": 2, "sessions": 2, "tool_executions": 2},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			router := gin.New()
			router.Use(func(c *gin.Context) {
				if tc.session != nil {
					c.Set(security.ContextSessionKey, *tc.session)
				}
				c.Next()
			})
			router.GET("/api/system/info", h.GetSystemStatus)
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/system/info", nil))
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
			}
			var body map[string]interface{}
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			dbInfo, _ := body["database"].(map[string]interface{})
			for key, want := range tc.want {
				got, ok := dbInfo[key].(float64)
				if !ok || int(got) != want {
					t.Fatalf("database.%s = %#v, want %d (body %s)", key, dbInfo[key], want, rec.Body.String())
				}
			}
			if tc.all {
				if _, ok := dbInfo["users"]; !ok {
					t.Fatalf("all-scope status missing database.users: %s", rec.Body.String())
				}
				if _, ok := dbInfo["audit_logs"]; !ok {
					t.Fatalf("all-scope status missing database.audit_logs: %s", rec.Body.String())
				}
				if _, ok := body["provider"]; !ok {
					t.Fatalf("all-scope status missing provider diagnostics: %s", rec.Body.String())
				}
				if _, ok := body["budget"]; !ok {
					t.Fatalf("all-scope status missing budget state: %s", rec.Body.String())
				}
			} else {
				for _, hidden := range []string{"users", "audit_logs"} {
					if _, ok := dbInfo[hidden]; ok {
						t.Fatalf("%s scope status leaked database.%s: %s", tc.name, hidden, rec.Body.String())
					}
				}
				for _, hidden := range []string{"provider", "budget"} {
					if _, ok := body[hidden]; ok {
						t.Fatalf("%s status leaked %s: %s", tc.name, hidden, rec.Body.String())
					}
				}
			}
		})
	}
}

func TestDashboardStatsScopesCountsToSessionAccess(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, err := database.NewDB(filepath.Join(t.TempDir(), "dashboard-scoped.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS hitl_interrupts (
		id TEXT PRIMARY KEY,
		conversation_id TEXT NOT NULL,
		message_id TEXT,
		mode TEXT NOT NULL,
		tool_name TEXT NOT NULL,
		tool_call_id TEXT,
		payload TEXT,
		status TEXT NOT NULL,
		reviewer TEXT NOT NULL DEFAULT 'human',
		decision TEXT,
		decision_comment TEXT,
		created_at DATETIME NOT NULL,
		decided_at DATETIME
	)`); err != nil {
		t.Fatal(err)
	}

	p1, err := db.CreateProject(&database.Project{Name: "p1"})
	if err != nil {
		t.Fatal(err)
	}
	p2, err := db.CreateProject(&database.Project{Name: "p2"})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetResourceOwner("project", p1.ID, "u1"); err != nil {
		t.Fatal(err)
	}
	if err := db.SetResourceOwner("project", p2.ID, "u2"); err != nil {
		t.Fatal(err)
	}
	c1, err := db.CreateConversation("c1", database.ConversationCreateMeta{ProjectID: p1.ID})
	if err != nil {
		t.Fatal(err)
	}
	c2, err := db.CreateConversation("c2", database.ConversationCreateMeta{ProjectID: p2.ID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.UpsertAssets([]*database.Asset{{IP: "192.0.2.1", Port: 443, Protocol: "https"}}, "u1"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.UpsertAssets([]*database.Asset{{IP: "192.0.2.2", Port: 443, Protocol: "https"}}, "u2"); err != nil {
		t.Fatal(err)
	}
	v1, err := db.CreateVulnerability(&database.Vulnerability{
		ConversationID: c1.ID, Title: "u1 finding", Severity: "critical", Status: "open", Target: "192.0.2.1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetResourceOwner("vulnerability", v1.ID, "u1"); err != nil {
		t.Fatal(err)
	}
	v2, err := db.CreateVulnerability(&database.Vulnerability{
		ConversationID: c2.ID, Title: "u2 finding", Severity: "high", Status: "confirmed", Target: "192.0.2.2",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetResourceOwner("vulnerability", v2.ID, "u2"); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for _, exec := range []*mcp.ToolExecution{
		{ID: "exec-u1", ToolName: "probe", Status: "completed", StartTime: now, OwnerUserID: "u1", ConversationID: c1.ID},
		{ID: "exec-u2", ToolName: "probe", Status: "completed", StartTime: now, OwnerUserID: "u2", ConversationID: c2.ID},
	} {
		if err := db.SaveToolExecution(exec); err != nil {
			t.Fatal(err)
		}
	}
	for _, row := range []struct{ id, conv string }{{"h-u1", c1.ID}, {"h-u2", c2.ID}} {
		if _, err := db.Exec(`INSERT INTO hitl_interrupts (id, conversation_id, mode, tool_name, status, created_at)
			VALUES (?, ?, 'approval', 'exec', 'pending', ?)`, row.id, row.conv, now.Format(time.RFC3339)); err != nil {
			t.Fatal(err)
		}
	}

	type statsResponse struct {
		Projects      int `json:"projects"`
		AgentSessions int `json:"agent_sessions"`
		ToolExecs     int `json:"tool_executions"`
		Assets        int `json:"assets"`
		Vulns         int `json:"vulnerabilities"`
		Critical      int `json:"critical_vulns"`
		High          int `json:"high_vulns"`
		HitlPending   int `json:"hitl_pending"`
		VulnsByStatus struct {
			Open      int `json:"open"`
			Confirmed int `json:"confirmed"`
		} `json:"vulns_by_status"`
		Trend []struct {
			Count int `json:"count"`
		} `json:"tool_exec_trend"`
	}

	h := &MonitorHandler{db: db, logger: zap.NewNop()}
	cases := []struct {
		name    string
		session *security.Session
		want    statsResponse
	}{
		{
			name:    "u1 assigned sees only u1 resources",
			session: &security.Session{UserID: "u1", Scope: database.RBACScopeAssigned},
			want:    statsResponse{Projects: 1, AgentSessions: 1, ToolExecs: 1, Assets: 1, Vulns: 1, Critical: 1, High: 0, HitlPending: 1},
		},
		{
			name:    "u2 own sees only u2 resources",
			session: &security.Session{UserID: "u2", Scope: database.RBACScopeOwn},
			want:    statsResponse{Projects: 1, AgentSessions: 1, ToolExecs: 1, Assets: 1, Vulns: 1, Critical: 0, High: 1, HitlPending: 1},
		},
		{
			name:    "unrelated user sees nothing",
			session: &security.Session{UserID: "u3", Scope: database.RBACScopeAssigned},
			want:    statsResponse{},
		},
		{
			name:    "missing session fails closed",
			session: nil,
			want:    statsResponse{},
		},
		{
			name:    "all scope sees everything",
			session: &security.Session{UserID: "admin", Scope: database.RBACScopeAll},
			want:    statsResponse{Projects: 2, AgentSessions: 2, ToolExecs: 2, Assets: 2, Vulns: 2, Critical: 1, High: 1, HitlPending: 2},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			router := gin.New()
			router.Use(func(c *gin.Context) {
				if tc.session != nil {
					c.Set(security.ContextSessionKey, *tc.session)
				}
				c.Next()
			})
			router.GET("/api/dashboard/stats", h.GetDashboardStats)
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/dashboard/stats", nil))
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, body %s", rec.Code, rec.Body.String())
			}
			var got statsResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if got.Projects != tc.want.Projects || got.AgentSessions != tc.want.AgentSessions ||
				got.ToolExecs != tc.want.ToolExecs || got.Assets != tc.want.Assets ||
				got.Vulns != tc.want.Vulns || got.Critical != tc.want.Critical ||
				got.High != tc.want.High || got.HitlPending != tc.want.HitlPending {
				t.Fatalf("stats = %+v, want %+v", got, tc.want)
			}
			if tc.want.Vulns > 0 {
				if tc.want.Critical > 0 && got.VulnsByStatus.Open != 1 {
					t.Fatalf("open status count = %d, want 1", got.VulnsByStatus.Open)
				}
				if tc.want.High > 0 && got.VulnsByStatus.Confirmed != 1 {
					t.Fatalf("confirmed status count = %d, want 1", got.VulnsByStatus.Confirmed)
				}
			} else if got.VulnsByStatus.Open != 0 || got.VulnsByStatus.Confirmed != 0 {
				t.Fatalf("hidden status counts leaked: %+v", got.VulnsByStatus)
			}
			trendTotal := 0
			for _, day := range got.Trend {
				trendTotal += day.Count
			}
			if trendTotal != tc.want.ToolExecs {
				t.Fatalf("trend total = %d, want %d", trendTotal, tc.want.ToolExecs)
			}
		})
	}
}
