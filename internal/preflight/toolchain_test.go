package preflight

import (
	"strings"
	"testing"

	"kestrel/internal/config"
)

func TestPreflightRecipeToolchainNoToolsIsOK(t *testing.T) {
	if res := checkRecipeToolchain(nil); res.Status != StatusOK {
		t.Fatalf("nil config status = %v, want OK", res.Status)
	}
	cfg := &config.Config{}
	cfg.Security.Tools = []config.ToolConfig{{Name: "off", Command: "off", Enabled: false}}
	if res := checkRecipeToolchain(cfg); res.Status != StatusOK {
		t.Fatalf("disabled-only status = %v, want OK (details=%q)", res.Status, res.Details)
	}
}

func TestPreflightRecipeToolchainWarnsWithActionableRemediation(t *testing.T) {
	cfg := &config.Config{}
	cfg.Security.Tools = []config.ToolConfig{
		{Name: "masscan", Command: "kestrel-test-definitely-missing-masscan", Enabled: true},
	}
	res := checkRecipeToolchain(cfg)
	if res.Status != StatusWarn {
		t.Fatalf("status = %v, want WARN (details=%q)", res.Status, res.Details)
	}
	if !strings.Contains(res.Details, "masscan") {
		t.Fatalf("details do not name the missing recipe: %q", res.Details)
	}
	if !strings.Contains(res.Remediation, "kestrel toolchain setup -profile network -apply") {
		t.Fatalf("remediation does not suggest the curated network profile: %q", res.Remediation)
	}
}
