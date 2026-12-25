package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestHardenedDefaultsOffAndScopeFileResolution(t *testing.T) {
	example, err := Load(filepath.Join("..", "..", "config.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if example.Security.Hardened.Enabled {
		t.Fatal("config.example.yaml must ship the hardened profile off")
	}
	if example.Security.ScopeFile != "" {
		t.Fatalf("example scope_file = %q, want empty", example.Security.ScopeFile)
	}
	if example.Security.Sandbox.DenyNetwork {
		t.Fatal("example sandbox deny_network must default off")
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	content := `server:
  host: 127.0.0.1
  port: 8080
security:
  hardened:
    enabled: true
  scope_file: scopes/engagement.yaml
  process_isolation:
    mode: required
    cgroup_root: auto
  sandbox:
    mode: required
    deny_network: true
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.Security.Hardened.Enabled {
		t.Fatal("hardened.enabled was not loaded")
	}
	want := filepath.Join(dir, "scopes", "engagement.yaml")
	if loaded.Security.ScopeFile != want {
		t.Fatalf("relative security.scope_file = %q, want %q", loaded.Security.ScopeFile, want)
	}
	if !loaded.Security.Sandbox.DenyNetwork {
		t.Fatal("sandbox.deny_network was not loaded")
	}

	// An absolute scope_file stays unchanged.
	abs := filepath.Join(dir, "absolute-scope.yaml")
	if err := os.WriteFile(path, []byte("security:\n  scope_file: "+abs+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err = Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Security.ScopeFile != abs {
		t.Fatalf("absolute security.scope_file = %q, want %q", loaded.Security.ScopeFile, abs)
	}
	if loaded.Security.Hardened.Enabled {
		t.Fatal("hardened.enabled should default off when omitted")
	}
}
