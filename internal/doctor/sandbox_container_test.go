package doctor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kestrel/internal/config"
)

func TestCheckToolSandboxContainerHonestAvailability(t *testing.T) {
	empty := t.TempDir()
	t.Setenv("PATH", empty)
	cfg := &config.Config{}
	cfg.Security.Sandbox.Mode = "auto"
	cfg.Security.Sandbox.Backend = "container"
	cfg.Security.Sandbox.Container.Image = "sandbox:test"
	res := checkToolSandbox(cfg)
	if res.Status != StatusWarn || !strings.Contains(res.Details, "backend container") || !strings.Contains(res.Details, "unavailable") || !strings.Contains(res.Details, "degrades") {
		t.Fatalf("missing runtime check = %+v", res)
	}
	cfg.Security.Sandbox.Mode = "required"
	res = checkToolSandbox(cfg)
	if res.Status != StatusWarn || !strings.Contains(res.Details, "fails start-up") {
		t.Fatalf("required missing runtime check = %+v", res)
	}

	dir := t.TempDir()
	script := filepath.Join(dir, "docker")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	res = checkToolSandbox(cfg)
	if res.Status != StatusOK || !strings.Contains(res.Details, "runtime docker available") || !strings.Contains(res.Details, "image present locally") || !strings.Contains(res.Details, "--network none") || !strings.Contains(res.Details, "read-only root") {
		t.Fatalf("available runtime and image check = %+v", res)
	}

	// A present runtime binary is not enough: an unreachable daemon or a
	// missing local image is a warning, and required mode says it fails start-up.
	failDir := t.TempDir()
	failScript := filepath.Join(failDir, "docker")
	if err := os.WriteFile(failScript, []byte("#!/bin/sh\necho 'Error response from daemon: No such image: sandbox:test' >&2\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", failDir)
	cfg.Security.Sandbox.Mode = "auto"
	res = checkToolSandbox(cfg)
	if res.Status != StatusWarn || !strings.Contains(res.Details, "image") || !strings.Contains(res.Details, "sandbox:test") || !strings.Contains(res.Details, "degrades") {
		t.Fatalf("missing image auto check = %+v", res)
	}
	cfg.Security.Sandbox.Mode = "required"
	res = checkToolSandbox(cfg)
	if res.Status != StatusWarn || !strings.Contains(res.Details, "fails start-up") || !strings.Contains(res.Details, "managed task") {
		t.Fatalf("missing image required check = %+v", res)
	}
}
