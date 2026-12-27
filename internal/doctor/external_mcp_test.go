package doctor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kestrel/internal/config"
)

func TestCheckExternalMCPReadinessHonestStates(t *testing.T) {
	if res := checkExternalMCP(nil); res.Status != StatusOK || !strings.Contains(res.Details, "not a bundled scanner suite") {
		t.Fatalf("nil config readiness = %+v", res)
	}
	empty := &config.Config{}
	if res := checkExternalMCP(empty); res.Status != StatusOK || !strings.Contains(res.Details, "no external MCP servers configured") {
		t.Fatalf("empty config readiness = %+v", res)
	}
	disabled := &config.Config{ExternalMCP: config.ExternalMCPConfig{Servers: map[string]config.ExternalMCPServerConfig{
		"lab": {Command: "definitely-missing-kestrel-tool", ExternalMCPEnable: false},
	}}}
	if res := checkExternalMCP(disabled); res.Status != StatusOK || !strings.Contains(res.Details, "all disabled") {
		t.Fatalf("disabled servers readiness = %+v", res)
	}
}

func TestCheckExternalMCPReadinessReportsMissingPrerequisites(t *testing.T) {
	cfg := &config.Config{ExternalMCP: config.ExternalMCPConfig{Servers: map[string]config.ExternalMCPServerConfig{
		"missing-stdio": {Command: "kestrel-test-definitely-missing-mcp-bin", ExternalMCPEnable: true},
		"bad-http":      {Type: "http", URL: "ftp://example.test/mcp", ExternalMCPEnable: true},
		"bad-type":      {Type: "carrier-pigeon", ExternalMCPEnable: true},
	}}}
	res := checkExternalMCP(cfg)
	if res.Status != StatusWarn {
		t.Fatalf("status = %v, want WARN: %+v", res.Status, res)
	}
	for _, want := range []string{"missing-stdio", "not found in PATH", "bad-http", "invalid http url", "bad-type", "unsupported transport"} {
		if !strings.Contains(res.Details, want) {
			t.Fatalf("details missing %q: %q", want, res.Details)
		}
	}
	if !strings.Contains(res.Remediation, "external_mcp.servers.missing-stdio.command") && !strings.Contains(res.Remediation, "install the command") {
		t.Fatalf("remediation is not actionable: %q", res.Remediation)
	}
}

func TestCheckExternalMCPReadinessAcceptsReadyServer(t *testing.T) {
	cmd := filepath.Join(t.TempDir(), "mcp-server")
	if err := writeExecutableForTest(cmd); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{ExternalMCP: config.ExternalMCPConfig{Servers: map[string]config.ExternalMCPServerConfig{
		"local": {Command: cmd, ExternalMCPEnable: true},
		"web":   {Type: "http", URL: "https://mcp.example.test/mcp", ExternalMCPEnable: true},
	}}}
	res := checkExternalMCP(cfg)
	if res.Status != StatusOK || !strings.Contains(res.Details, "2 enabled of 2 configured") || !strings.Contains(res.Details, "mcp:external:execute") {
		t.Fatalf("ready servers = %+v", res)
	}
}

func writeExecutableForTest(path string) error {
	return os.WriteFile(path, []byte("#!/bin/sh\nexit 0\n"), 0o755)
}
