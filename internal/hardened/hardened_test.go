package hardened

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kestrel/internal/config"
	"kestrel/internal/processguard"
	"kestrel/internal/toolsandbox"
)

func validScope(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "scope.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

const goodScope = `version: 1
target_name: test
in_scope:
  domains:
    - example.com
options:
  fail_closed: true
  block_cloud_metadata: true
  allow_localhost: false
`

func validHardenedConfig() *config.Config {
	cfg := &config.Config{}
	cfg.Security.Hardened.Enabled = true
	cfg.Security.ProcessIsolation.Mode = "required"
	cfg.Security.ProcessIsolation.CgroupRoot = "auto"
	cfg.Security.Sandbox.Mode = "required"
	cfg.Security.Sandbox.DenyNetwork = true
	return cfg
}

func okProbes() Probes {
	return Probes{
		CheckProcessIsolation: func(_ context.Context, opts processguard.Options) (string, error) {
			if opts.Mode != "required" || opts.CgroupRoot != "auto" {
				return "", errors.New("probe got wrong options")
			}
			return "cgroup_v2", nil
		},
		CheckSandbox: func(policy toolsandbox.Policy) (string, error) {
			if policy.Mode != "required" || !policy.DenyNetwork {
				return "", errors.New("sandbox probe got wrong policy")
			}
			return "read-only Landlock confinement + seccomp network denial", nil
		},
	}
}

func TestEvaluateDisabledDoesNothing(t *testing.T) {
	cfg := &config.Config{}
	called := false
	res := Evaluate(context.Background(), cfg, "", Probes{
		CheckProcessIsolation: func(context.Context, processguard.Options) (string, error) {
			called = true
			return "", nil
		},
		CheckSandbox: func(toolsandbox.Policy) (string, error) {
			called = true
			return "", nil
		},
	})
	if res.Enabled || !res.OK() || len(res.Issues) != 0 || called {
		t.Fatalf("disabled hardened profile ran probes or reported issues: %+v called=%v", res, called)
	}
	if res := Evaluate(context.Background(), nil, "", Probes{}); res.Enabled || !res.OK() {
		t.Fatalf("nil config hardened result = %+v", res)
	}
}

func TestEvaluateRequiresAllPrerequisites(t *testing.T) {
	cfg := &config.Config{}
	cfg.Security.Hardened.Enabled = true
	cfg.Security.Sandbox.ReadOnly = boolPtr(false)
	res := Evaluate(context.Background(), cfg, "", Probes{})
	if !res.Enabled || res.OK() {
		t.Fatalf("incomplete hardened profile passed: %+v", res)
	}
	areas := map[string]int{}
	for _, issue := range res.Issues {
		areas[issue.Area]++
		if issue.Message == "" || issue.Remediation == "" {
			t.Fatalf("issue missing message/remediation: %+v", issue)
		}
	}
	if areas["process_isolation"] == 0 || areas["sandbox"] == 0 || areas["scope"] == 0 {
		t.Fatalf("issues do not cover all areas: %+v", res.Issues)
	}
	var msgs []string
	for _, issue := range res.Issues {
		msgs = append(msgs, issue.Message)
	}
	joined := strings.Join(msgs, "; ")
	for _, want := range []string{"process isolation mode", "cgroup_root", "sandbox mode", "read_only is false", "deny_network is false", "no scope file"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing issue %q in %q", want, joined)
		}
	}
	if err := IssueError(res.Issues); err == nil || !strings.Contains(err.Error(), "hardened profile prerequisites unmet") {
		t.Fatalf("IssueError = %v", err)
	}
}

func TestEvaluateValidProcessProfilePasses(t *testing.T) {
	scopePath := validScope(t, goodScope)
	cfg := validHardenedConfig()
	cfg.Security.ScopeFile = scopePath
	probes := okProbes()
	res := Evaluate(context.Background(), cfg, "", probes)
	if !res.OK() {
		t.Fatalf("valid hardened profile failed: %+v", res.Issues)
	}
	if res.ProcessBackend != "cgroup_v2" || !strings.Contains(res.SandboxDetails, "seccomp network denial") {
		t.Fatalf("result details not reported: %+v", res)
	}
	if res.ScopeFile != scopePath || res.Scope == nil || len(res.Scope.InScopeDomains) != 1 {
		t.Fatalf("scope not loaded/reported: %+v", res)
	}
	if err := IssueError(nil); err != nil {
		t.Fatalf("IssueError(nil) = %v", err)
	}
}

func TestEvaluateCLIScopeOverrideWins(t *testing.T) {
	cfgScope := validScope(t, goodScope)
	cliScope := validScope(t, goodScope)
	cfg := validHardenedConfig()
	cfg.Security.ScopeFile = cfgScope
	got := ScopePath(cfg, cliScope)
	if got != cliScope {
		t.Fatalf("ScopePath with CLI override = %q, want %q", got, cliScope)
	}
	if got := ScopePath(cfg, ""); got != cfgScope {
		t.Fatalf("ScopePath fallback = %q, want %q", got, cfgScope)
	}
	res := Evaluate(context.Background(), cfg, cliScope, okProbes())
	if !res.OK() || res.ScopeFile != cliScope {
		t.Fatalf("CLI scope override not honored: %+v", res)
	}
}

func TestEvaluateRejectsWeakScopes(t *testing.T) {
	cases := map[string]struct {
		body string
		want string
	}{
		"fail open": {
			body: "in_scope:\n  domains: [example.com]\noptions:\n  fail_closed: false\n  block_cloud_metadata: true\n",
			want: "fail_closed: false",
		},
		"metadata allowed": {
			body: "in_scope:\n  domains: [example.com]\noptions:\n  fail_closed: true\n  block_cloud_metadata: false\n",
			want: "block_cloud_metadata: false",
		},
		"empty allowlist": {
			body: "in_scope: {}\noptions:\n  fail_closed: true\n  block_cloud_metadata: true\n",
			want: "no in_scope rules",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			scopePath := validScope(t, tc.body)
			res := Evaluate(context.Background(), validHardenedConfig(), scopePath, okProbes())
			if res.OK() {
				t.Fatalf("weak scope %q passed", name)
			}
			found := false
			for _, issue := range res.Issues {
				if issue.Area == "scope" && strings.Contains(issue.Message, tc.want) {
					found = true
				}
			}
			if !found {
				t.Fatalf("missing scope issue %q in %+v", tc.want, res.Issues)
			}
		})
	}

	// Missing and unreadable scope files fail closed.
	res := Evaluate(context.Background(), validHardenedConfig(), filepath.Join(t.TempDir(), "missing.yaml"), okProbes())
	if res.OK() || !strings.Contains(IssueError(res.Issues).Error(), "scope file is not usable") {
		t.Fatalf("missing scope file passed: %+v", res.Issues)
	}
	bad := validScope(t, "in_scope:\n  cidrs: [not-a-cidr]\n")
	res = Evaluate(context.Background(), validHardenedConfig(), bad, okProbes())
	if res.OK() || !strings.Contains(IssueError(res.Issues).Error(), "scope file is not usable") {
		t.Fatalf("invalid scope file passed: %+v", res.Issues)
	}
}

func TestEvaluateRejectsUnmetHostCapabilities(t *testing.T) {
	scopePath := validScope(t, goodScope)
	probes := Probes{
		CheckProcessIsolation: func(context.Context, processguard.Options) (string, error) {
			return "", errors.New("cgroup root is not writable")
		},
		CheckSandbox: func(toolsandbox.Policy) (string, error) {
			return "", errors.New("landlock unavailable")
		},
	}
	res := Evaluate(context.Background(), validHardenedConfig(), scopePath, probes)
	if res.OK() {
		t.Fatal("failed host probes still passed")
	}
	joined := IssueError(res.Issues).Error()
	if !strings.Contains(joined, "process isolation host check failed: cgroup root is not writable") {
		t.Fatalf("process isolation failure not reported: %s", joined)
	}
	if !strings.Contains(joined, "tool sandbox host check failed: landlock unavailable") {
		t.Fatalf("sandbox failure not reported: %s", joined)
	}
	if res.ProcessBackend != "" || res.SandboxDetails != "" {
		t.Fatalf("failed probes must not report backend/details: %+v", res)
	}
}

func TestEvaluateContainerBackendRequiresImageAndInherentNetworkConfinement(t *testing.T) {
	scopePath := validScope(t, goodScope)
	cfg := validHardenedConfig()
	cfg.Security.Sandbox.Backend = "container"
	cfg.Security.Sandbox.DenyNetwork = false // container backend already uses --network none
	cfg.Security.Sandbox.Container.Image = "kestrel-sandbox:test"
	var seen toolsandbox.Policy
	probes := Probes{
		CheckProcessIsolation: func(context.Context, processguard.Options) (string, error) { return "cgroup_v2", nil },
		CheckSandbox: func(p toolsandbox.Policy) (string, error) {
			seen = p
			return "container via docker image kestrel-sandbox:test (--network none, read-only root)", nil
		},
	}
	res := Evaluate(context.Background(), cfg, scopePath, probes)
	if !res.OK() {
		t.Fatalf("valid container hardened profile failed: %+v", res.Issues)
	}
	if seen.Backend != "container" || seen.Container.Image != "kestrel-sandbox:test" || !strings.Contains(res.SandboxDetails, "--network none") {
		t.Fatalf("container policy/report mismatch: seen=%+v result=%+v", seen, res)
	}

	cfg.Security.Sandbox.Container.Image = ""
	res = Evaluate(context.Background(), cfg, scopePath, probes)
	if res.OK() || !strings.Contains(IssueError(res.Issues).Error(), "no local image") {
		t.Fatalf("container profile without image passed: %+v", res.Issues)
	}

	cfg = validHardenedConfig()
	cfg.Security.Sandbox.Backend = "bogus"
	res = Evaluate(context.Background(), cfg, scopePath, okProbes())
	if res.OK() || !strings.Contains(IssueError(res.Issues).Error(), "unknown tool sandbox backend") {
		t.Fatalf("unknown backend passed: %+v", res.Issues)
	}
}

func TestDefaultCheckSandboxReportsContainerRuntime(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "docker")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	policy := toolsandbox.Policy{Mode: "required", Backend: "container", Container: toolsandbox.ContainerPolicy{Image: "sandbox:test"}}
	details, err := defaultCheckSandbox(policy)
	if err != nil {
		t.Fatalf("fake runtime should pass: %v", err)
	}
	for _, want := range []string{"container via docker", "sandbox:test", "--network none", "read-only root"} {
		if !strings.Contains(details, want) {
			t.Fatalf("details %q missing %q", details, want)
		}
	}

	t.Setenv("PATH", t.TempDir())
	if _, err := defaultCheckSandbox(policy); err == nil || !strings.Contains(err.Error(), "container runtime") {
		t.Fatalf("missing runtime error = %v", err)
	}
}

func boolPtr(b bool) *bool { return &b }
