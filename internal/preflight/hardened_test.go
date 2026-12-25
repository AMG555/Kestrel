package preflight

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kestrel/internal/config"
	"kestrel/internal/hardened"
	"kestrel/internal/processguard"
	"kestrel/internal/toolsandbox"
)

func writeHardenedScope(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "scope.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

const preflightGoodScope = `version: 1
target_name: test
in_scope:
  domains:
    - example.com
options:
  fail_closed: true
  block_cloud_metadata: true
`

func hardenedPreflightConfig(scope string) *config.Config {
	cfg := &config.Config{}
	cfg.Security.Hardened.Enabled = true
	cfg.Security.ScopeFile = scope
	cfg.Security.ProcessIsolation.Mode = "required"
	cfg.Security.ProcessIsolation.CgroupRoot = "auto"
	cfg.Security.Sandbox.Mode = "required"
	cfg.Security.Sandbox.DenyNetwork = true
	return cfg
}

func findPreflightCheck(t *testing.T, rep *Report, name string) Check {
	t.Helper()
	for _, c := range rep.Checks {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("preflight check %q not found in %+v", name, rep.Checks)
	return Check{}
}

func passingHardenedProbes() *hardened.Probes {
	return &hardened.Probes{
		CheckProcessIsolation: func(context.Context, processguard.Options) (string, error) {
			return "cgroup_v2", nil
		},
		CheckSandbox: func(policy toolsandbox.Policy) (string, error) {
			return "read-only Landlock confinement + seccomp network denial", nil
		},
	}
}

func TestPreflightHardenedDisabledIsOK(t *testing.T) {
	rep := Run(context.Background(), Options{Config: &config.Config{}})
	c := findPreflightCheck(t, rep, "Hardened Profile")
	if c.Status != StatusOK || !strings.Contains(c.Details, "off") {
		t.Fatalf("disabled hardened check = %+v", c)
	}
}

func TestPreflightHardenedEnabledFailsOnUnmetPrerequisites(t *testing.T) {
	cfg := &config.Config{}
	cfg.Security.Hardened.Enabled = true
	cfg.Security.Sandbox.ReadOnly = boolPtrForTest(false)
	rep := Run(context.Background(), Options{Config: cfg, HardenedProbes: passingHardenedProbes()})
	c := findPreflightCheck(t, rep, "Hardened Profile")
	if c.Status != StatusFail {
		t.Fatalf("unmet hardened profile should FAIL, got %+v", c)
	}
	for _, want := range []string{"process_isolation", "sandbox", "scope", "deny_network", "read_only"} {
		if !strings.Contains(c.Details, want) {
			t.Fatalf("details %q missing %q", c.Details, want)
		}
	}
	if c.Remediation == "" {
		t.Fatal("failed hardened check needs remediation")
	}
	if rep.OK {
		t.Fatal("report should be blocking when hardened prerequisites fail")
	}
}

func TestPreflightHardenedEnabledPassReportsEffectiveControls(t *testing.T) {
	scope := writeHardenedScope(t, preflightGoodScope)
	cfg := hardenedPreflightConfig(scope)
	rep := Run(context.Background(), Options{Config: cfg, HardenedScopeFile: scope, HardenedProbes: passingHardenedProbes()})
	c := findPreflightCheck(t, rep, "Hardened Profile")
	if c.Status != StatusOK {
		t.Fatalf("valid hardened profile failed: %+v", c)
	}
	for _, want := range []string{"process isolation required (cgroup_v2)", "sandbox required", "seccomp network denial", "fail_closed=true", "block_cloud_metadata=true"} {
		if !strings.Contains(c.Details, want) {
			t.Fatalf("details %q missing %q", c.Details, want)
		}
	}
}

func TestPreflightHardenedHostFailureIsBlocking(t *testing.T) {
	scope := writeHardenedScope(t, preflightGoodScope)
	cfg := hardenedPreflightConfig(scope)
	probes := &hardened.Probes{
		CheckProcessIsolation: func(context.Context, processguard.Options) (string, error) {
			return "", os.ErrPermission
		},
		CheckSandbox: func(toolsandbox.Policy) (string, error) {
			return "", os.ErrNotExist
		},
	}
	rep := Run(context.Background(), Options{Config: cfg, HardenedProbes: probes})
	c := findPreflightCheck(t, rep, "Hardened Profile")
	if c.Status != StatusFail || !strings.Contains(c.Details, "process isolation host check failed") || !strings.Contains(c.Details, "tool sandbox host check failed") {
		t.Fatalf("host probe failures not reported as FAIL: %+v", c)
	}
}

func boolPtrForTest(b bool) *bool { return &b }
