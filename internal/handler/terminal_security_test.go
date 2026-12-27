package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

func TestTerminalOriginAllowed(t *testing.T) {
	req := func(origin string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "https://kestrel.example/terminal/ws", nil)
		r.Host = "kestrel.example"
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		return r
	}
	cases := []struct {
		name    string
		origin  string
		allowed []string
		want    bool
	}{
		{name: "no origin for non-browser client", origin: "", want: true},
		{name: "same host", origin: "https://kestrel.example", want: true},
		{name: "same host different port rejected", origin: "https://kestrel.example:8443", want: false},
		{name: "foreign origin rejected", origin: "https://evil.example", want: false},
		{name: "null origin rejected", origin: "null", want: false},
		{name: "wildcard never accepted", origin: "https://evil.example", allowed: []string{"*"}, want: false},
		{name: "configured exact origin", origin: "https://trusted.example", allowed: []string{"https://trusted.example"}, want: true},
		{name: "configured origin with path rejected", origin: "https://trusted.example/path", allowed: []string{"https://trusted.example"}, want: false},
		{name: "malformed origin rejected", origin: "https://trusted.example?x=1", allowed: []string{"https://trusted.example"}, want: false},
		{name: "userinfo origin rejected", origin: "https://user@trusted.example", allowed: []string{"https://trusted.example"}, want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := terminalOriginAllowed(req(tc.origin), tc.allowed); got != tc.want {
				t.Fatalf("terminalOriginAllowed(%q) = %v, want %v", tc.origin, got, tc.want)
			}
		})
	}
}

func TestTerminalDisabledRejectsAllEndpoints(t *testing.T) {
	gin.SetMode(gin.TestMode)
	h := NewTerminalHandler(zap.NewNop())
	h.SetDisabled(true)
	router := gin.New()
	router.POST("/terminal/run", h.RunCommand)
	router.POST("/terminal/exec", h.RunCommand)
	router.POST("/terminal/run/stream", h.RunCommandStream)
	router.GET("/terminal/ws", h.RunCommandWS)

	for _, path := range []string{"/terminal/run", "/terminal/exec", "/terminal/run/stream"} {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"command":"id"}`))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "terminal_disabled") {
			t.Fatalf("%s disabled response = %d %s", path, w.Code, w.Body.String())
		}
	}
	req := httptest.NewRequest(http.MethodGet, "/terminal/ws", nil)
	req.Header.Set("Origin", "https://evil.example")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "terminal_disabled") {
		t.Fatalf("terminal ws disabled response = %d %s", w.Code, w.Body.String())
	}
}
