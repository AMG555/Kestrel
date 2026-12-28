package handler

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
	"kestrel/internal/c2"
	"kestrel/internal/database"
	"kestrel/internal/security"
)

func TestC2TaskWaitAndCancelRejectForeignTask(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "access.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.CreateC2Listener(&database.C2Listener{ID: "l_foreign", Name: "test", Type: "http_beacon", BindHost: "127.0.0.1", BindPort: 12345, Status: "stopped", CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := db.SetResourceOwner("c2_listener", "l_foreign", "owner"); err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertC2Session(&database.C2Session{ID: "s_foreign", ListenerID: "l_foreign", ImplantUUID: "test-uuid", Status: "active", FirstSeenAt: time.Now(), LastCheckIn: time.Now()}); err != nil {
		t.Fatal(err)
	}
	task := &database.C2Task{ID: "t_foreign", SessionID: "s_foreign", TaskType: "exec", Status: "queued", CreatedAt: time.Now()}
	if err := db.CreateC2Task(task); err != nil {
		t.Fatal(err)
	}
	h := NewC2Handler(c2.NewManager(db, zap.NewNop(), t.TempDir()), zap.NewNop())
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set(security.ContextSessionKey, security.Session{UserID: "other", Scope: database.RBACScopeOwn, Permissions: map[string]bool{"c2:read": true, "c2:write": true}})
	})
	r.GET("/tasks/:id/wait", h.WaitTask)
	r.POST("/tasks/:id/cancel", h.CancelTask)
	for _, req := range []*http.Request{
		httptest.NewRequest(http.MethodGet, "/tasks/t_foreign/wait", nil),
		httptest.NewRequest(http.MethodPost, "/tasks/t_foreign/cancel", nil),
	} {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Fatalf("%s: status=%d body=%s", req.URL, w.Code, w.Body.String())
		}
	}
	saved, err := db.GetC2Task(task.ID)
	if err != nil || saved.Status != "queued" {
		t.Fatalf("foreign task mutated: %#v, %v", saved, err)
	}
	// The same endpoints must still work for the listener's owner.
	owned := gin.New()
	owned.Use(func(c *gin.Context) {
		c.Set(security.ContextSessionKey, security.Session{UserID: "owner", Scope: database.RBACScopeOwn, Permissions: map[string]bool{"c2:read": true, "c2:write": true}})
	})
	owned.GET("/tasks/:id/wait", h.WaitTask)
	owned.POST("/tasks/:id/cancel", h.CancelTask)
	for _, req := range []*http.Request{
		httptest.NewRequest(http.MethodPost, "/tasks/t_foreign/cancel", nil),
		httptest.NewRequest(http.MethodGet, "/tasks/t_foreign/wait", nil),
	} {
		w := httptest.NewRecorder()
		owned.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("owner %s: status=%d body=%s", req.URL, w.Code, w.Body.String())
		}
	}
}

func TestC2GetSessionAndBeaconAliasRejectForeignOwner(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "session-access.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.CreateC2Listener(&database.C2Listener{ID: "l_owned", Name: "owned", Type: "http_beacon", BindHost: "127.0.0.1", BindPort: 12346, Status: "stopped", CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := db.SetResourceOwner("c2_listener", "l_owned", "owner"); err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertC2Session(&database.C2Session{ID: "s_owned", ListenerID: "l_owned", ImplantUUID: "owned-uuid", Status: "active", FirstSeenAt: time.Now(), LastCheckIn: time.Now()}); err != nil {
		t.Fatal(err)
	}
	h := NewC2Handler(c2.NewManager(db, zap.NewNop(), t.TempDir()), zap.NewNop())

	newRouter := func(userID string) *gin.Engine {
		r := gin.New()
		r.Use(func(c *gin.Context) {
			c.Set(security.ContextSessionKey, security.Session{UserID: userID, Scope: database.RBACScopeOwn, Permissions: map[string]bool{"c2:read": true, "c2:write": true}})
		})
		r.GET("/beacons/:id", h.GetSession)
		return r
	}
	for _, userID := range []string{"other", "owner"} {
		r := newRouter(userID)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/beacons/s_owned", nil))
		if userID == "other" && w.Code != http.StatusForbidden {
			t.Fatalf("foreign GetSession status=%d, want 403: %s", w.Code, w.Body.String())
		}
		if userID == "owner" && w.Code != http.StatusOK {
			t.Fatalf("owner GetSession status=%d, want 200: %s", w.Code, w.Body.String())
		}
	}

	mw := gin.New()
	mw.Use(func(c *gin.Context) {
		c.Set(security.ContextSessionKey, security.Session{
			UserID: "other", Scope: database.RBACScopeOwn,
			Permissions:      map[string]bool{"c2:read": true},
			PermissionScopes: map[string]string{"c2:read": database.RBACScopeOwn},
		})
		c.Next()
	})
	mw.Use(security.RBACMiddleware(db))
	mw.GET("/api/c2/beacons/:id", func(c *gin.Context) { c.Status(http.StatusOK) })
	w := httptest.NewRecorder()
	mw.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/c2/beacons/s_owned", nil))
	if w.Code != http.StatusForbidden {
		t.Fatalf("beacon alias middleware status=%d, want 403: %s", w.Code, w.Body.String())
	}
}
