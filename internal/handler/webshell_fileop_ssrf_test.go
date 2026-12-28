package handler

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"kestrel/internal/database"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

func TestWebshellFileOpRejectsPrivateTargets(t *testing.T) {
	gin.SetMode(gin.TestMode)
	user := &database.RBACUser{ID: "u_fileop", Username: "operator"}
	h := NewWebShellHandler(zap.NewNop(), nil)
	targets := []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://127.0.0.1:8080/admin.php",
		"http://10.0.0.1/shell.php",
		"http://192.168.1.10/shell.php",
		"http://metadata.google.internal/computeMetadata/v1/",
	}
	for _, target := range targets {
		w := performWebshellJSON(user, http.MethodPost, "/api/webshell/file", map[string]interface{}{
			"url":    target,
			"action": "list",
			"path":   ".",
			"os":     "linux",
		}, h.FileOp)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("FileOp(%q) status = %d, want %d: %s", target, w.Code, http.StatusBadRequest, w.Body.String())
		}
	}
}

func TestWebshellFileOpWithConnectionRejectsPrivateTarget(t *testing.T) {
	h := NewWebShellHandler(zap.NewNop(), nil)
	conn := &database.WebShellConnection{
		ID:       "ws_private",
		URL:      "http://169.254.169.254/latest/meta-data/",
		Type:     "php",
		Method:   "post",
		CmdParam: "cmd",
		OS:       "linux",
	}
	if _, ok, errMsg := h.FileOpWithConnection(conn, "list", ".", "", ""); ok || errMsg == "" {
		t.Fatalf("FileOpWithConnection allowed private target: ok=%v errMsg=%q", ok, errMsg)
	}
}

func TestWebshellFileOpAllowsConfiguredLoopback(t *testing.T) {
	gin.SetMode(gin.TestMode)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Form.Get("pass") != "test-only" {
			t.Errorf("unexpected password: %q", r.Form.Get("pass"))
		}
		_, _ = w.Write([]byte("file-output"))
	}))
	defer srv.Close()

	user := &database.RBACUser{ID: "u_fileop_loopback", Username: "operator"}
	h := NewWebShellHandler(zap.NewNop(), nil)
	h.AllowLoopback = true
	w := performWebshellJSON(user, http.MethodPost, "/api/webshell/file", map[string]interface{}{
		"url":      srv.URL + "/shell.php",
		"password": "test-only",
		"action":   "list",
		"path":     ".",
		"os":       "linux",
	}, h.FileOp)
	if w.Code != http.StatusOK {
		t.Fatalf("loopback FileOp status = %d, want 200: %s", w.Code, w.Body.String())
	}
}
