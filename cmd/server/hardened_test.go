package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kestrel/internal/config"
	"kestrel/internal/hardened"
)

func writeHardenedMainScope(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "scope.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

const mainGoodScope = `version: 1
target_name: test
in_scope:
  domains:
    - example.com
options:
  fail_closed: true
  block_cloud_metadata: true
`

func mainHardenedConfig(scope string) *config.Config {
	cfg := &config.Config{}
	cfg.Security.Hardened.Enabled = true
	cfg.Security.ScopeFile = scope
	cfg.Security.ProcessIsolation.Mode = "required"
	cfg.Security.ProcessIsolation.CgroupRoot = "auto"
	cfg.Security.Sandbox.Mode = "required"
	cfg.Security.Sandbox.DenyNetwork = true
	return cfg
}

func TestCheckHardenedFlagConflicts(t *testing.T) {
	disabled := &config.Config{}
	if err := checkHardenedFlagConflicts(disabled, true, "example.com"); err != nil {
		t.Fatalf("disabled hardened profile should allow flags: %v", err)
	}
	enabled := &config.Config{}
	enabled.Security.Hardened.Enabled = true
	if err := checkHardenedFlagConflicts(enabled, true, ""); err == nil || !strings.Contains(err.Error(), "-allow-imds conflicts") {
		t.Fatalf("-allow-imds conflict error = %v", err)
	}
	if err := checkHardenedFlagConflicts(enabled, false, "evil.example"); err == nil || !strings.Contains(err.Error(), "-scope-exempt conflicts") {
		t.Fatalf("-scope-exempt conflict error = %v", err)
	}
	if err := checkHardenedFlagConflicts(enabled, false, ""); err != nil {
		t.Fatalf("hardened profile without weakening flags rejected: %v", err)
	}
}

func TestValidateHardenedConfigStaticPrerequisites(t *testing.T) {
	if err := validateHardenedConfig(&config.Config{}, ""); err != nil {
		t.Fatalf("disabled hardened profile should pass: %v", err)
	}

	scope := writeHardenedMainScope(t, mainGoodScope)
	cfg := mainHardenedConfig(scope)
	if err := validateHardenedConfig(cfg, scope); err != nil {
		t.Fatalf("valid hardened config failed static validation: %v", err)
	}

	bad := &config.Config{}
	bad.Security.Hardened.Enabled = true
	bad.Security.Sandbox.ReadOnly = boolPtrMain(false)
	err := validateHardenedConfig(bad, "")
	if err == nil {
		t.Fatal("incomplete hardened config passed")
	}
	for _, want := range []string{"process isolation mode", "sandbox mode", "read_only is false", "deny_network is false", "no scope file"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q missing %q", err.Error(), want)
		}
	}

	weakScope := writeHardenedMainScope(t, "in_scope: {}\noptions:\n  fail_closed: false\n  block_cloud_metadata: false\n")
	cfg = mainHardenedConfig(weakScope)
	err = validateHardenedConfig(cfg, weakScope)
	if err == nil || !strings.Contains(err.Error(), "fail_closed: false") || !strings.Contains(err.Error(), "block_cloud_metadata: false") || !strings.Contains(err.Error(), "no in_scope rules") {
		t.Fatalf("weak hardened scope error = %v", err)
	}

	// CLI scope override wins over the configured path.
	cliScope := writeHardenedMainScope(t, mainGoodScope)
	cfg = mainHardenedConfig(filepath.Join(t.TempDir(), "missing.yaml"))
	if err := validateHardenedConfig(cfg, cliScope); err != nil {
		t.Fatalf("CLI scope override should satisfy hardened profile: %v", err)
	}
}

func TestHardenedScopePathPrecedence(t *testing.T) {
	cfg := &config.Config{}
	cfg.Security.ScopeFile = "/config/scope.yaml"
	if got := hardened.ScopePath(cfg, ""); got != "/config/scope.yaml" {
		t.Fatalf("fallback scope = %q", got)
	}
	if got := hardened.ScopePath(cfg, "/cli/scope.yaml"); got != "/cli/scope.yaml" {
		t.Fatalf("CLI override scope = %q", got)
	}
}

func boolPtrMain(b bool) *bool { return &b }
