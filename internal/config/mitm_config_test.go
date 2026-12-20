package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kestrel/internal/mitm"
)

func TestMITMConfigDefaultsOffAndExampleSafe(t *testing.T) {
	var zero MITMConfig
	if zero.Enabled {
		t.Fatal("mitm must default off")
	}
	eff := zero.ToMitmConfig()
	norm := eff.Normalize()
	if norm.ListenAddr != mitm.DefaultListenAddr || norm.MaxBodyBytes != mitm.DefaultMaxBodyBytes ||
		norm.MaxConnections != mitm.DefaultMaxConnections || norm.ConnectTimeout != mitm.DefaultConnectTimeout ||
		norm.IdleTimeout != mitm.DefaultIdleTimeout {
		t.Fatalf("zero MITM config effective values = %+v", norm)
	}

	example, err := Load(filepath.Join("..", "..", "config.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if example.MITM.Enabled {
		t.Fatal("config.example.yaml must ship mitm disabled")
	}
	if len(example.MITM.AllowedHosts) != 0 || example.MITM.ScopeFile != "" {
		t.Fatalf("example mitm must ship without a guard policy configured: %+v", example.MITM)
	}
	if example.MITM.AllowPrivate {
		t.Fatal("example mitm must ship allow_private false")
	}
}

func TestMITMConfigLoadsAndResolvesRelativePaths(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	content := `server:
  host: 127.0.0.1
  port: 8080
mitm:
  enabled: true
  listen_addr: 127.0.0.1:8899
  allowed_hosts:
    - example.com
    - "*.example.org"
  scope_file: scope.yaml
  allow_private: true
  max_body_bytes: 1024
  connect_timeout_seconds: 5
  idle_timeout_seconds: 30
  ca_valid_days: 30
  ca_rotate_before_days: 5
  max_connections: 12
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !loaded.MITM.Enabled || loaded.MITM.ListenAddr != "127.0.0.1:8899" {
		t.Fatalf("MITM block not loaded: %+v", loaded.MITM)
	}
	if want := filepath.Join(dir, "data", "mitm-ca"); loaded.MITM.CADir != want {
		t.Fatalf("default mitm.ca_dir = %q, want %q", loaded.MITM.CADir, want)
	}
	if want := filepath.Join(dir, "scope.yaml"); loaded.MITM.ScopeFile != want {
		t.Fatalf("relative scope_file = %q, want %q", loaded.MITM.ScopeFile, want)
	}
	if len(loaded.MITM.AllowedHosts) != 2 || !loaded.MITM.AllowPrivate || loaded.MITM.MaxBodyBytes != 1024 {
		t.Fatalf("MITM values = %+v", loaded.MITM)
	}
	eff := loaded.MITM.ToMitmConfig()
	if eff.ConnectTimeout != 5*time.Second || eff.IdleTimeout != 30*time.Second ||
		eff.CAValidFor != 30*24*time.Hour || eff.CARotateBefore != 5*24*time.Hour || eff.MaxConnections != 12 {
		t.Fatalf("ToMitmConfig = %+v", eff)
	}
	if err := mitm.ValidateConfig(eff); err != nil {
		t.Fatalf("loaded MITM config invalid: %v", err)
	}

	// An explicit relative ca_dir resolves beside the config file too.
	relDir := t.TempDir()
	relPath := filepath.Join(relDir, "config.yaml")
	if err := os.WriteFile(relPath, []byte("server:\n  host: 127.0.0.1\n  port: 8080\nmitm:\n  enabled: true\n  ca_dir: certs/ca\n  allowed_hosts:\n    - example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	relLoaded, err := Load(relPath)
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(relDir, "certs", "ca"); relLoaded.MITM.CADir != want {
		t.Fatalf("relative ca_dir = %q, want %q", relLoaded.MITM.CADir, want)
	}
}

func TestMITMConfigRejectsInvalidEnabledValues(t *testing.T) {
	dir := t.TempDir()
	base := "server:\n  host: 127.0.0.1\n  port: 8080\nmitm:\n  enabled: true\n"
	cases := map[string]string{
		"no guard":                  "  listen_addr: 127.0.0.1:8888\n",
		"non-loopback bind":         "  listen_addr: 0.0.0.0:8888\n  allowed_hosts: [example.com]\n",
		"invalid allowed host":      "  allowed_hosts: [\"https://example.com/path\"]\n",
		"negative body bytes":       "  allowed_hosts: [example.com]\n  max_body_bytes: -1\n",
		"too large body bytes":      "  allowed_hosts: [example.com]\n  max_body_bytes: 2097152\n",
		"negative connect timeout":  "  allowed_hosts: [example.com]\n  connect_timeout_seconds: -1\n",
		"too large connect timeout": "  allowed_hosts: [example.com]\n  connect_timeout_seconds: 301\n",
		"too large idle timeout":    "  allowed_hosts: [example.com]\n  idle_timeout_seconds: 3601\n",
		"negative max connections":  "  allowed_hosts: [example.com]\n  max_connections: -1\n",
		"too large max conns":       "  allowed_hosts: [example.com]\n  max_connections: 4097\n",
		"rotation >= validity":      "  allowed_hosts: [example.com]\n  ca_valid_days: 10\n  ca_rotate_before_days: 10\n",
		"negative ca days":          "  allowed_hosts: [example.com]\n  ca_valid_days: -1\n",
		"negative rotate days":      "  allowed_hosts: [example.com]\n  ca_rotate_before_days: -1\n",
	}
	for name, body := range cases {
		path := filepath.Join(dir, strings.ReplaceAll(name, " ", "_")+".yaml")
		if err := os.WriteFile(path, []byte(base+body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil {
			t.Errorf("%s: invalid MITM config accepted", name)
		}
	}
}
