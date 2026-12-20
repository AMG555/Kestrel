package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSandboxContainerConfigLoadsAndExampleDisabled(t *testing.T) {
	example, err := Load(filepath.Join("..", "..", "config.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if sandboxEnabledMode(example.Security.Sandbox.Mode) {
		t.Fatal("config.example.yaml must ship the tool sandbox off")
	}
	if example.Security.Sandbox.Backend != "" || example.Security.Sandbox.Container.Image != "" {
		t.Fatalf("example sandbox container should be zero by default: %+v", example.Security.Sandbox)
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	content := `server:
  host: 127.0.0.1
  port: 8080
security:
  sandbox:
    mode: required
    backend: container
    root: sandbox-root
    container:
      runtime: podman
      image: kestrel-sandbox:latest
      memory_mb: 1024
      cpus: 1.5
      pids_limit: 128
      user: "1000:1000"
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	sb := loaded.Security.Sandbox
	if sb.Mode != "required" || sb.Backend != "container" || sb.Container.Runtime != "podman" || sb.Container.Image != "kestrel-sandbox:latest" ||
		sb.Container.MemoryMB != 1024 || sb.Container.CPUs != 1.5 || sb.Container.PidsLimit != 128 || sb.Container.User != "1000:1000" {
		t.Fatalf("container sandbox config not loaded: %+v", sb)
	}
}

func sandboxEnabledMode(mode string) bool {
	return mode == "auto" || mode == "required"
}
