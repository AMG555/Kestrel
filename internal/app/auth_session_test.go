package app

import (
	"path/filepath"
	"testing"

	"kestrel/internal/authsession"
	"kestrel/internal/config"

	"go.uber.org/zap"
)

func TestAuthCookieProvider(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "auth-session.json")
	if err := authsession.Save(path, &authsession.Session{
		Version: authsession.SessionVersion,
		Cookies: []authsession.SavedCookie{
			{Name: "sid", Value: "tok-123"},
			{Name: "csrf", Value: "abc"},
		},
	}); err != nil {
		t.Fatalf("save session: %v", err)
	}

	cfg := &config.Config{}
	cfg.Security.AuthSessionFile = path
	if got, want := authCookieProvider(cfg, zap.NewNop())(), "sid=tok-123; csrf=abc"; got != want {
		t.Fatalf("cookies = %q, want %q", got, want)
	}

	// An empty path disables the feature: no session, no cookies.
	cfg.Security.AuthSessionFile = ""
	if got := authCookieProvider(cfg, zap.NewNop())(); got != "" {
		t.Fatalf("disabled provider = %q, want empty", got)
	}

	// A missing file yields "" rather than failing the tool that asked.
	cfg.Security.AuthSessionFile = filepath.Join(dir, "absent.json")
	if got := authCookieProvider(cfg, zap.NewNop())(); got != "" {
		t.Fatalf("missing file = %q, want empty", got)
	}

	// A nil config is safe.
	if got := authCookieProvider(nil, nil)(); got != "" {
		t.Fatalf("nil config = %q, want empty", got)
	}
}
