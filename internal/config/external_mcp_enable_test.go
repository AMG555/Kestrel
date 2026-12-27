package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadHonorsExplicitExternalMCPEnableFalse(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.yaml")
	content := `external_mcp:
  servers:
    explicit-false:
      command: npx
      external_mcp_enable: false
    explicit-true:
      command: npx
      external_mcp_enable: true
    omitted:
      command: npx
    disabled:
      command: npx
      disabled: true
`
	if err := os.WriteFile(configPath, []byte(content), 0644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(configPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	servers := cfg.ExternalMCP.Servers
	if servers["explicit-false"].ExternalMCPEnable {
		t.Fatal("explicit external_mcp_enable: false was overwritten to true")
	}
	if !servers["explicit-true"].ExternalMCPEnable {
		t.Fatal("explicit external_mcp_enable: true should stay enabled")
	}
	if !servers["omitted"].ExternalMCPEnable {
		t.Fatal("omitted external_mcp_enable should follow official default of enabled")
	}
	if servers["disabled"].ExternalMCPEnable {
		t.Fatal("disabled: true should disable the server")
	}
}
