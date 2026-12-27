package app

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"kestrel/internal/config"
)

func TestTerminalDisabledByConfigurationOnAppRoutes(t *testing.T) {
	env := newBoundaryAppEnv(t, false, func(cfg *config.Config) {
		cfg.Security.TerminalDisabled = true
	})
	rec := env.request(t, http.MethodPost, "/api/terminal/run", env.token, `{"command":"id"}`)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "terminal_disabled") {
		t.Fatalf("disabled terminal = %d %s", rec.Code, rec.Body.String())
	}
}

func TestTerminalWebSocketRejectsForeignOriginOnAppRoute(t *testing.T) {
	env := newBoundaryAppEnv(t, false, nil)
	req := httptest.NewRequest(http.MethodGet, "/api/terminal/ws?token="+env.token, nil)
	req.Host = "kestrel.example"
	req.Header.Set("Origin", "https://evil.example")
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	rec := httptest.NewRecorder()
	env.app.Router().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("foreign-origin terminal websocket = %d, want 403: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(strings.ToLower(rec.Header().Get("Upgrade")), "websocket") {
		t.Fatalf("foreign-origin websocket was upgraded: %v", rec.Header())
	}
}
