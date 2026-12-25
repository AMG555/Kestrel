package doctor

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

func writeDoctorScope(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "scope.yaml")
	body := `version: 1
target_name: test
in_scope:
  domains:
    - example.com
options:
  fail_closed: true
  block_cloud_metadata: true
  allow_localhost: false
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCheckHardenedProfileDisabled(t *testing.T) {
	res := checkHardenedProfile(context.Background(), &config.Config{}, "")
	if res.Status != StatusOK || !strings.Contains(res.Details, "off") {
		t.Fatalf("disabled hardened profile = %+v", res)
	}
}

func TestCheckHardenedProfileReportsUnmetPrerequisites(t *testing.T) {
	cfg := &config.Config{}
	cfg.Security.Hardened.Enabled = true
	res := checkHardenedProfile(context.Background(), cfg, "")
	if res.Status != StatusFail {
		t.Fatalf("unmet hardened profile should FAIL, got %+v", res)
	}
	for _, want := range []string{"process_isolation", "sandbox", "scope"} {
		if !strings.Contains(res.Details, want) {
			t.Fatalf("details %q missing %q", res.Details, want)
		}
	}
	if res.Remediation == "" {
		t.Fatal("failed hardened check needs remediation")
	}
}

func TestCheckHardenedProfileReportsEffectiveControls(t *testing.T) {
	scope := writeDoctorScope(t)
	cfg := &config.Config{}
	cfg.Security.Hardened.Enabled = true
	cfg.Security.ScopeFile = scope
	cfg.Security.ProcessIsolation.Mode = "required"
	cfg.Security.ProcessIsolation.CgroupRoot = "auto"
	cfg.Security.Sandbox.Mode = "required"
	cfg.Security.Sandbox.DenyNetwork = true

	old := doctorHardenedProbes
	doctorHardenedProbes = func() hardened.Probes {
		return hardened.Probes{
			CheckProcessIsolation: func(context.Context, processguard.Options) (string, error) {
				return "cgroup_v2", nil
			},
			CheckSandbox: func(policy toolsandbox.Policy) (string, error) {
				if !policy.DenyNetwork {
					return "", os.ErrInvalid
				}
				return "read-only Landlock confinement + seccomp network denial", nil
			},
		}
	}
	defer func() { doctorHardenedProbes = old }()

	res := checkHardenedProfile(context.Background(), cfg, scope)
	if res.Status != StatusOK {
		t.Fatalf("valid hardened profile = %+v", res)
	}
	for _, want := range []string{"enabled", "cgroup_v2", "seccomp network denial", scope, "fail_closed=true", "loopback governed by scope rules"} {
		if !strings.Contains(res.Details, want) {
			t.Fatalf("details %q missing %q", res.Details, want)
		}
	}
}

func TestCheckToolSandboxReportsNetworkDenialPosture(t *testing.T) {
	cfg := &config.Config{}
	cfg.Security.Sandbox.Mode = "auto"
	cfg.Security.Sandbox.ReadOnly = boolPtrDoctor(false)
	cfg.Security.Sandbox.DenyNetwork = true
	res := checkToolSandbox(cfg)
	if !strings.Contains(res.Details, "filesystem confinement disabled") {
		t.Fatalf("read_only=false not reported: %+v", res)
	}
	if !strings.Contains(res.Details, "network denial") {
		t.Fatalf("deny_network not reported: %+v", res)
	}
	if toolsandbox.NetworkDenySupported() {
		if res.Status != StatusOK || !strings.Contains(res.Details, "seccomp: no sockets or io_uring") {
			t.Fatalf("available network denial not reported honestly: %+v", res)
		}
	} else if res.Status != StatusWarn {
		t.Fatalf("unsupported network denial should WARN, got %+v", res)
	}
}

func boolPtrDoctor(b bool) *bool { return &b }
