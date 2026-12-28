package handler

import (
	"bytes"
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

func TestC2HandlerEnforcesPerResourceAuthorization(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "c2-auth.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	ownedProject, err := db.CreateProject(&database.Project{ID: "p_owned", Name: "owned"})
	if err != nil {
		t.Fatal(err)
	}
	foreignProject, err := db.CreateProject(&database.Project{ID: "p_foreign", Name: "foreign"})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetResourceOwner("project", ownedProject.ID, "owner"); err != nil {
		t.Fatal(err)
	}
	if err := db.SetResourceOwner("project", foreignProject.ID, "other"); err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	listeners := []*database.C2Listener{
		{ID: "l_owned", ProjectID: ownedProject.ID, Name: "owned", Type: "http_beacon", BindHost: "127.0.0.1", BindPort: 18081, Status: "stopped", CreatedAt: now},
		{ID: "l_foreign", ProjectID: foreignProject.ID, Name: "foreign", Type: "http_beacon", BindHost: "127.0.0.1", BindPort: 18082, Status: "stopped", CreatedAt: now},
	}
	for i, l := range listeners {
		if err := db.CreateC2Listener(l); err != nil {
			t.Fatal(err)
		}
		owner := "owner"
		if i == 1 {
			owner = "other"
		}
		if err := db.SetResourceOwner("c2_listener", l.ID, owner); err != nil {
			t.Fatal(err)
		}
	}
	sessions := []*database.C2Session{
		{ID: "s_owned", ListenerID: "l_owned", ImplantUUID: "owned-uuid", Status: "active", SleepSeconds: 5, FirstSeenAt: now, LastCheckIn: now},
		{ID: "s_foreign", ListenerID: "l_foreign", ImplantUUID: "foreign-uuid", Status: "active", SleepSeconds: 5, FirstSeenAt: now, LastCheckIn: now},
	}
	for _, s := range sessions {
		if err := db.UpsertC2Session(s); err != nil {
			t.Fatal(err)
		}
	}
	for _, task := range []*database.C2Task{
		{ID: "t_owned", SessionID: "s_owned", TaskType: "exec", Status: "queued", CreatedAt: now},
		{ID: "t_foreign", SessionID: "s_foreign", TaskType: "exec", Status: "queued", CreatedAt: now},
	} {
		if err := db.CreateC2Task(task); err != nil {
			t.Fatal(err)
		}
	}

	h := NewC2Handler(c2.NewManager(db, zap.NewNop(), t.TempDir()), zap.NewNop())
	newRouter := func(session security.Session) *gin.Engine {
		r := gin.New()
		r.Use(func(c *gin.Context) {
			c.Set(security.ContextSessionKey, session)
		})
		r.GET("/listeners/:id", h.GetListener)
		r.PUT("/listeners/:id", h.UpdateListener)
		r.DELETE("/listeners/:id", h.DeleteListener)
		r.POST("/listeners/:id/start", h.StartListener)
		r.POST("/listeners/:id/stop", h.StopListener)
		r.DELETE("/sessions/:id", h.DeleteSession)
		r.PUT("/sessions/:id/sleep", h.SetSessionSleep)
		r.PUT("/sessions/:id/note", h.SetSessionNote)
		r.GET("/tasks/:id", h.GetTask)
		return r
	}
	do := func(r *gin.Engine, method, path, body string) *httptest.ResponseRecorder {
		var req *http.Request
		if body == "" {
			req = httptest.NewRequest(method, path, nil)
		} else {
			req = httptest.NewRequest(method, path, bytes.NewBufferString(body))
			req.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w
	}

	allPerms := map[string]bool{"c2:read": true, "c2:write": true, "c2:delete": true}
	intruder := security.Session{
		UserID:           "intruder",
		Scope:            database.RBACScopeOwn,
		Permissions:      allPerms,
		PermissionScopes: map[string]string{"c2:read": database.RBACScopeOwn, "c2:write": database.RBACScopeOwn, "c2:delete": database.RBACScopeOwn},
	}
	intruderRouter := newRouter(intruder)
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/listeners/l_owned", ""},
		{http.MethodPut, "/listeners/l_owned", `{"name":"hijacked","project_id":"p_owned","bind_host":"127.0.0.1","bind_port":18081}`},
		{http.MethodDelete, "/listeners/l_owned", ""},
		{http.MethodPost, "/listeners/l_owned/start", ""},
		{http.MethodPost, "/listeners/l_owned/stop", ""},
		{http.MethodDelete, "/sessions/s_owned", ""},
		{http.MethodPut, "/sessions/s_owned/sleep", `{"sleep_seconds":9,"jitter_percent":10}`},
		{http.MethodPut, "/sessions/s_owned/note", `{"note":"hijacked"}`},
		{http.MethodGet, "/tasks/t_owned", ""},
	} {
		w := do(intruderRouter, tc.method, tc.path, tc.body)
		if w.Code != http.StatusForbidden {
			t.Fatalf("intruder %s %s: status=%d body=%s", tc.method, tc.path, w.Code, w.Body.String())
		}
	}
	if saved, _ := db.GetC2Listener("l_owned"); saved == nil || saved.Name != "owned" {
		t.Fatalf("foreign listener mutation escaped: %#v", saved)
	}
	if saved, _ := db.GetC2Session("s_owned"); saved == nil || saved.Note != "" || saved.SleepSeconds != 5 {
		t.Fatalf("foreign session mutation escaped: %#v", saved)
	}
	if saved, _ := db.GetC2Task("t_owned"); saved == nil || saved.Status != "queued" {
		t.Fatalf("foreign task mutation escaped: %#v", saved)
	}

	// The broad role scope must not widen the permission-specific c2 scope.
	narrowC2 := security.Session{
		UserID:           "owner",
		Scope:            database.RBACScopeAll,
		Permissions:      allPerms,
		PermissionScopes: map[string]string{"c2:read": database.RBACScopeOwn, "c2:write": database.RBACScopeOwn, "c2:delete": database.RBACScopeOwn},
	}
	narrowRouter := newRouter(narrowC2)
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/listeners/l_foreign", ""},
		{http.MethodPut, "/listeners/l_foreign", `{"name":"hijacked","project_id":"p_foreign","bind_host":"127.0.0.1","bind_port":18082}`},
		{http.MethodDelete, "/sessions/s_foreign", ""},
	} {
		w := do(narrowRouter, tc.method, tc.path, tc.body)
		if w.Code != http.StatusForbidden {
			t.Fatalf("narrow-scope %s %s: status=%d body=%s", tc.method, tc.path, w.Code, w.Body.String())
		}
	}

	// A permission-specific all scope still grants that permission's read access.
	wideRead := security.Session{
		UserID:           "owner",
		Scope:            database.RBACScopeOwn,
		Permissions:      map[string]bool{"c2:read": true, "c2:write": true},
		PermissionScopes: map[string]string{"c2:read": database.RBACScopeAll, "c2:write": database.RBACScopeOwn},
	}
	w := do(newRouter(wideRead), http.MethodGet, "/listeners/l_foreign", "")
	if w.Code != http.StatusOK {
		t.Fatalf("wide-read GET listener: status=%d body=%s", w.Code, w.Body.String())
	}

	owner := security.Session{
		UserID:           "owner",
		Scope:            database.RBACScopeOwn,
		Permissions:      allPerms,
		PermissionScopes: map[string]string{"c2:read": database.RBACScopeOwn, "c2:write": database.RBACScopeOwn, "c2:delete": database.RBACScopeOwn},
	}
	ownerRouter := newRouter(owner)

	// Moving a listener into a project the caller cannot access is rejected.
	w = do(ownerRouter, http.MethodPut, "/listeners/l_owned", `{"name":"owned","project_id":"p_foreign","bind_host":"127.0.0.1","bind_port":18081}`)
	if w.Code != http.StatusForbidden {
		t.Fatalf("move listener to foreign project: status=%d body=%s", w.Code, w.Body.String())
	}
	if saved, _ := db.GetC2Listener("l_owned"); saved == nil || saved.ProjectID != ownedProject.ID {
		t.Fatalf("listener moved without project access: %#v", saved)
	}
	w = do(ownerRouter, http.MethodPut, "/listeners/l_owned", `{"name":"renamed","project_id":"p_owned","bind_host":"127.0.0.1","bind_port":18081}`)
	if w.Code != http.StatusOK {
		t.Fatalf("owner update listener: status=%d body=%s", w.Code, w.Body.String())
	}
	if saved, _ := db.GetC2Listener("l_owned"); saved == nil || saved.Name != "renamed" {
		t.Fatalf("owner listener update not saved: %#v", saved)
	}

	// Owned resources remain usable for the owner.
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/tasks/t_owned", ""},
		{http.MethodPut, "/sessions/s_owned/note", `{"note":"owner note"}`},
		{http.MethodPut, "/sessions/s_owned/sleep", `{"sleep_seconds":7,"jitter_percent":5}`},
	} {
		w := do(ownerRouter, tc.method, tc.path, tc.body)
		if w.Code != http.StatusOK {
			t.Fatalf("owner %s %s: status=%d body=%s", tc.method, tc.path, w.Code, w.Body.String())
		}
	}
	if saved, _ := db.GetC2Session("s_owned"); saved == nil || saved.Note != "owner note" || saved.SleepSeconds != 7 {
		t.Fatalf("owner session changes not saved: %#v", saved)
	}
	if w := do(ownerRouter, http.MethodDelete, "/sessions/s_owned", ""); w.Code != http.StatusOK {
		t.Fatalf("owner delete session: status=%d body=%s", w.Code, w.Body.String())
	}
	if w := do(ownerRouter, http.MethodDelete, "/listeners/l_owned", ""); w.Code != http.StatusOK {
		t.Fatalf("owner delete listener: status=%d body=%s", w.Code, w.Body.String())
	}
	if saved, err := db.GetC2Listener("l_owned"); err != nil || saved != nil {
		t.Fatalf("owner listener not deleted: %#v %v", saved, err)
	}

	// Missing permission data must fail closed even with all scope.
	noPermissions := security.Session{UserID: "owner", Scope: database.RBACScopeAll}
	if w := do(newRouter(noPermissions), http.MethodGet, "/listeners/l_foreign", ""); w.Code != http.StatusForbidden {
		t.Fatalf("nil-permission GET listener: status=%d body=%s", w.Code, w.Body.String())
	}
}
