package doctor

import (
	"strings"
	"testing"

	"kestrel/internal/config"
)

func TestCheckRecipeToolchainNoToolsIsOK(t *testing.T) {
	if res := checkRecipeToolchain(nil); res.Status != StatusOK {
		t.Fatalf("nil config status = %v, want OK", res.Status)
	}
	cfg := &config.Config{}
	if res := checkRecipeToolchain(cfg); res.Status != StatusOK {
		t.Fatalf("no tools status = %v, want OK", res.Status)
	}
	cfg.Security.Tools = []config.ToolConfig{
		{Name: "off", Command: "off", Enabled: false},
		{Name: "query", Command: "internal:query_execution_result", Enabled: true},
	}
	if res := checkRecipeToolchain(cfg); res.Status != StatusOK {
		t.Fatalf("disabled/internal-only status = %v, details=%q", res.Status, res.Details)
	}
}

func TestCheckRecipeToolchainNamesMissingDependenciesAndProfile(t *testing.T) {
	cfg := &config.Config{}
	cfg.Security.Tools = []config.ToolConfig{
		{Name: "masscan", Command: "kestrel-test-definitely-missing-masscan", Enabled: true},
		{Name: "off", Command: "off", Enabled: false},
	}
	res := checkRecipeToolchain(cfg)
	if res.Status != StatusWarn {
		t.Fatalf("status = %v, want WARN (details=%q)", res.Status, res.Details)
	}
	if !strings.Contains(res.Details, "masscan") || !strings.Contains(res.Details, "1 of 1") {
		t.Fatalf("details do not name the missing recipe: %q", res.Details)
	}
	if !strings.Contains(res.Remediation, "kestrel toolchain check") {
		t.Fatalf("remediation does not point at toolchain check: %q", res.Remediation)
	}
	if !strings.Contains(res.Remediation, "kestrel toolchain setup -profile network -apply") {
		t.Fatalf("remediation does not suggest the curated network profile: %q", res.Remediation)
	}
}
