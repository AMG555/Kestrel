package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadPreservesExternalMCPPlaceholders(t *testing.T) {
	t.Setenv("KESTREL_PLACEHOLDER_TOKEN", "expanded-secret-value")
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.yaml")
	content := `external_mcp:
  servers:
    placeholder-server:
      type: http
      url: https://mcp.example.test/mcp?token=${KESTREL_PLACEHOLDER_TOKEN}
      headers:
        Authorization: Bearer ${KESTREL_PLACEHOLDER_TOKEN}
      env:
        API_KEY: ${KESTREL_PLACEHOLDER_TOKEN}
      args:
        - --token
        - ${KESTREL_PLACEHOLDER_TOKEN}
      external_mcp_enable: false
`
	if err := os.WriteFile(configPath, []byte(content), 0644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(configPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	server, ok := cfg.ExternalMCP.Servers["placeholder-server"]
	if !ok {
		t.Fatal("placeholder-server missing from loaded config")
	}
	if server.URL != "https://mcp.example.test/mcp?token=${KESTREL_PLACEHOLDER_TOKEN}" {
		t.Fatalf("URL = %q, want preserved placeholder", server.URL)
	}
	if server.Headers["Authorization"] != "Bearer ${KESTREL_PLACEHOLDER_TOKEN}" {
		t.Fatalf("Authorization header = %q, want preserved placeholder", server.Headers["Authorization"])
	}
	if server.Env["API_KEY"] != "${KESTREL_PLACEHOLDER_TOKEN}" {
		t.Fatalf("env API_KEY = %q, want preserved placeholder", server.Env["API_KEY"])
	}
	if len(server.Args) != 2 || server.Args[1] != "${KESTREL_PLACEHOLDER_TOKEN}" {
		t.Fatalf("args = %#v, want preserved placeholder", server.Args)
	}
}
