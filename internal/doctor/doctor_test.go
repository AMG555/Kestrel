package doctor

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"kestrel/internal/config"
)

func TestRunDiagnostics(t *testing.T) {
	cfg := &config.Config{}
	cfg.Database.Path = t.TempDir() + "/test.db"
	cfg.Server.Host = "127.0.0.1"
	cfg.Server.Port = 64321
	cfg.Auth.JWTSecret = "very-long-secret-key-that-is-at-least-32-chars-long"

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	rep := RunDiagnostics(ctx, cfg)
	if rep == nil {
		t.Fatal("expected non-nil report")
	}
	if len(rep.Checks) < 6 {
		t.Fatalf("expected at least 6 checks, got %d", len(rep.Checks))
	}

	var buf bytes.Buffer
	PrintReport(&buf, rep)
	out := buf.String()
	if len(out) == 0 {
		t.Fatal("expected non-empty formatted report")
	}
	t.Logf("Doctor output:\n%s", out)
}

func TestCheckUnknownConfigKeys(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	clean := dir + "/clean.yaml"
	if err := os.WriteFile(clean, []byte("server:\n  host: 127.0.0.1\nsecurity:\n  enforce_command_guard: true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if res := checkUnknownConfigKeys(clean); res.Status != StatusOK {
		t.Fatalf("clean config reported as %s: %+v", res.Status, res)
	}

	bad := dir + "/bad.yaml"
	if err := os.WriteFile(bad, []byte("server:\n  host: 127.0.0.1\nsecurity:\n  enforce_command_guards: true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res := checkUnknownConfigKeys(bad)
	if res.Status != StatusWarn {
		t.Fatalf("typoed config reported as %s, want WARN: %+v", res.Status, res)
	}
	if !strings.Contains(res.Details, "security.enforce_command_guards") {
		t.Fatalf("details do not name the key: %q", res.Details)
	}
	if res.Remediation == "" {
		t.Fatal("a warning must carry remediation")
	}

	// A missing path is not an error (embeddable without a config file).
	if res := checkUnknownConfigKeys(""); res.Status != StatusOK {
		t.Fatalf("empty path reported as %s, want OK", res.Status)
	}
}

func TestCheckPathGuard(t *testing.T) {
	t.Parallel()
	on := &config.Config{}
	if res := checkPathGuard(on); res.Status != StatusOK {
		t.Fatalf("default path guard reported as %s: %+v", res.Status, res)
	}

	off := false
	disabled := &config.Config{}
	disabled.Security.PathGuard = &off
	if res := checkPathGuard(disabled); res.Status != StatusWarn {
		t.Fatalf("disabled path guard reported as %s, want WARN", res.Status)
	}

	empty := &config.Config{}
	empty.Security.DeniedPaths = []string{}
	if res := checkPathGuard(empty); res.Status != StatusWarn {
		t.Fatalf("empty deny list reported as %s, want WARN", res.Status)
	}
}
