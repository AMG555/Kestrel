package mcp

import (
	"testing"

	"kestrel/internal/config"
)

func TestRuntimeExternalMCPServerConfigExpandsPrivateCopy(t *testing.T) {
	t.Setenv("KESTREL_RUNTIME_MCP_TOKEN", "runtime-secret-value")
	stored := config.ExternalMCPServerConfig{
		Type: "http",
		URL:  "https://mcp.example.test/mcp?token=${KESTREL_RUNTIME_MCP_TOKEN}",
		Args: []string{"--token", "${KESTREL_RUNTIME_MCP_TOKEN}"},
		Env: map[string]string{
			"API_KEY": "${KESTREL_RUNTIME_MCP_TOKEN}",
		},
		Headers: map[string]string{
			"Authorization": "Bearer ${KESTREL_RUNTIME_MCP_TOKEN}",
		},
	}

	runtimeCfg := runtimeExternalMCPServerConfig(stored)
	if runtimeCfg.URL != "https://mcp.example.test/mcp?token=runtime-secret-value" {
		t.Fatalf("runtime URL = %q", runtimeCfg.URL)
	}
	if runtimeCfg.Args[1] != "runtime-secret-value" {
		t.Fatalf("runtime args = %#v", runtimeCfg.Args)
	}
	if runtimeCfg.Env["API_KEY"] != "runtime-secret-value" {
		t.Fatalf("runtime env = %#v", runtimeCfg.Env)
	}
	if runtimeCfg.Headers["Authorization"] != "Bearer runtime-secret-value" {
		t.Fatalf("runtime headers = %#v", runtimeCfg.Headers)
	}

	// The stored configuration and its nested maps/slices must remain raw.
	if stored.URL != "https://mcp.example.test/mcp?token=${KESTREL_RUNTIME_MCP_TOKEN}" {
		t.Fatalf("stored URL mutated: %q", stored.URL)
	}
	if stored.Args[1] != "${KESTREL_RUNTIME_MCP_TOKEN}" {
		t.Fatalf("stored args mutated: %#v", stored.Args)
	}
	if stored.Env["API_KEY"] != "${KESTREL_RUNTIME_MCP_TOKEN}" {
		t.Fatalf("stored env mutated: %#v", stored.Env)
	}
	if stored.Headers["Authorization"] != "Bearer ${KESTREL_RUNTIME_MCP_TOKEN}" {
		t.Fatalf("stored headers mutated: %#v", stored.Headers)
	}
}

func TestExternalMCPManagerPreservesRawPlaceholders(t *testing.T) {
	t.Setenv("KESTREL_MANAGER_MCP_TOKEN", "manager-secret-value")
	manager := NewExternalMCPManager(nil)
	t.Cleanup(manager.StopAll)

	cfg := config.ExternalMCPServerConfig{
		Type:              "http",
		URL:               "https://mcp.example.test/mcp?token=${KESTREL_MANAGER_MCP_TOKEN}",
		Env:               map[string]string{"API_KEY": "${KESTREL_MANAGER_MCP_TOKEN}"},
		Headers:           map[string]string{"Authorization": "Bearer ${KESTREL_MANAGER_MCP_TOKEN}"},
		Args:              []string{"--token", "${KESTREL_MANAGER_MCP_TOKEN}"},
		ExternalMCPEnable: false,
	}
	if err := manager.AddOrUpdateConfig("raw-placeholder", cfg); err != nil {
		t.Fatalf("AddOrUpdateConfig: %v", err)
	}
	// Mutating the caller's maps/slices after storing must not change stored config.
	cfg.Env["API_KEY"] = "caller-mutated"
	cfg.Args[1] = "caller-mutated"
	cfg.Headers["Authorization"] = "caller-mutated"

	configs := manager.GetConfigs()
	got := configs["raw-placeholder"]
	if got.URL != "https://mcp.example.test/mcp?token=${KESTREL_MANAGER_MCP_TOKEN}" {
		t.Fatalf("stored URL = %q", got.URL)
	}
	if got.Env["API_KEY"] != "${KESTREL_MANAGER_MCP_TOKEN}" {
		t.Fatalf("stored env = %#v", got.Env)
	}
	if got.Args[1] != "${KESTREL_MANAGER_MCP_TOKEN}" {
		t.Fatalf("stored args = %#v", got.Args)
	}
	if got.Headers["Authorization"] != "Bearer ${KESTREL_MANAGER_MCP_TOKEN}" {
		t.Fatalf("stored headers = %#v", got.Headers)
	}
}
