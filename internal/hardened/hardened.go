// Package hardened validates and probes Kestrel's opt-in hardened runtime
// profile: required OS process isolation, required filesystem and network
// confinement for tool subprocesses, and a fail-closed egress scope document.
// It never weakens the individual guards; it only refuses to let a deployment
// claim the hardened posture unless every prerequisite is actually in place.
package hardened

import (
	"context"
	"fmt"
	"strings"

	"kestrel/internal/config"
	"kestrel/internal/processguard"
	"kestrel/internal/toolguard"
	"kestrel/internal/toolsandbox"
)

// Issue is one unmet hardened-profile prerequisite.
type Issue struct {
	// Area is process_isolation, sandbox or scope.
	Area        string
	Message     string
	Remediation string
}

// Probes are the host capability checks used by Evaluate. The default probes
// touch the real kernel and configured runtime; tests and doctor/preflight
// embeddings can substitute bounded fakes.
type Probes struct {
	// CheckProcessIsolation exercises task containment for the given options.
	CheckProcessIsolation func(ctx context.Context, opts processguard.Options) (backend string, err error)
	// CheckSandbox validates the sandbox policy against this host and returns
	// an honest description of what would be enforced.
	CheckSandbox func(policy toolsandbox.Policy) (details string, err error)
}

// DefaultProbes uses the real processguard and toolsandbox capability probes.
func DefaultProbes() Probes {
	return Probes{
		CheckProcessIsolation: processguard.CheckWithOptions,
		CheckSandbox:          defaultCheckSandbox,
	}
}

// Enabled reports whether the hardened profile is turned on.
func Enabled(cfg *config.Config) bool {
	return cfg != nil && cfg.Security.Hardened.Enabled
}

// ScopePath returns the effective scope file: the CLI override when set,
// otherwise the configured security.scope_file (already resolved against the
// config directory by config.Load).
func ScopePath(cfg *config.Config, cliScope string) string {
	if p := strings.TrimSpace(cliScope); p != "" {
		return p
	}
	if cfg != nil {
		return strings.TrimSpace(cfg.Security.ScopeFile)
	}
	return ""
}

// SandboxPolicy converts the config block into the runtime sandbox policy.
func SandboxPolicy(sb config.SandboxConfig) toolsandbox.Policy {
	return toolsandbox.Policy{
		Mode:         sb.Mode,
		Backend:      sb.Backend,
		Root:         sb.Root,
		WritableDirs: sb.WritableDirs,
		ReadOnly:     sb.ReadOnly,
		DenyNetwork:  sb.DenyNetwork,
		UID:          sb.UID,
		GID:          sb.GID,
		Container: toolsandbox.ContainerPolicy{
			Runtime:   sb.Container.Runtime,
			Image:     sb.Container.Image,
			MemoryMB:  sb.Container.MemoryMB,
			CPUs:      sb.Container.CPUs,
			PidsLimit: sb.Container.PidsLimit,
			User:      sb.Container.User,
		},
	}
}

// ProcessIsolationOptions converts the config block into processguard options.
func ProcessIsolationOptions(pi config.ProcessIsolationConfig) processguard.Options {
	return processguard.Options{
		Mode:           pi.Mode,
		CgroupRoot:     pi.CgroupRoot,
		MaxProcesses:   pi.MaxProcesses,
		MemoryMaxBytes: pi.MemoryMaxBytes,
		CPUQuotaMicros: pi.CPUQuotaMicros,
	}
}

// Result is the outcome of evaluating the hardened profile.
type Result struct {
	Enabled        bool
	Issues         []Issue
	Scope          *toolguard.ScopeFilePolicy
	ScopeFile      string
	ProcessBackend string
	SandboxDetails string
}

// OK reports whether the profile is satisfied (or disabled).
func (r Result) OK() bool { return len(r.Issues) == 0 }

// Evaluate validates the hardened profile's static configuration, its scope
// document, and the host's ability to enforce every requested control.
func Evaluate(ctx context.Context, cfg *config.Config, scopePath string, probes Probes) Result {
	res := Result{Enabled: Enabled(cfg)}
	if !res.Enabled {
		return res
	}
	if scopePath == "" {
		scopePath = ScopePath(cfg, "")
	}
	res.ScopeFile = scopePath
	if probes.CheckProcessIsolation == nil {
		probes.CheckProcessIsolation = DefaultProbes().CheckProcessIsolation
	}
	if probes.CheckSandbox == nil {
		probes.CheckSandbox = DefaultProbes().CheckSandbox
	}

	piConfigured := true
	pi := cfg.Security.ProcessIsolation
	if !strings.EqualFold(strings.TrimSpace(pi.Mode), "required") {
		piConfigured = false
		res.Issues = append(res.Issues, Issue{
			Area:        "process_isolation",
			Message:     fmt.Sprintf("process isolation mode is %q, hardened profile requires %q", strings.TrimSpace(pi.Mode), "required"),
			Remediation: "Set security.process_isolation.mode: required with a delegated cgroup v2 root.",
		})
	}
	if strings.TrimSpace(pi.CgroupRoot) == "" {
		piConfigured = false
		res.Issues = append(res.Issues, Issue{
			Area:        "process_isolation",
			Message:     "process isolation has no delegated cgroup_root",
			Remediation: "Set security.process_isolation.cgroup_root to the delegated cgroup v2 directory owned by this service (or auto when the service cgroup is delegated).",
		})
	}
	if piConfigured {
		backend, err := probes.CheckProcessIsolation(ctx, ProcessIsolationOptions(pi))
		if err != nil {
			res.Issues = append(res.Issues, Issue{
				Area:        "process_isolation",
				Message:     "process isolation host check failed: " + err.Error(),
				Remediation: "Delegate a writable cgroup v2 root (cpu, memory and pids controllers) to the Kestrel service and confirm the host supports the selected containment backend.",
			})
		} else {
			res.ProcessBackend = backend
		}
	}

	sbConfigured := true
	sb := cfg.Security.Sandbox
	backend := strings.ToLower(strings.TrimSpace(sb.Backend))
	if backend == "" {
		backend = "process"
	}
	if !strings.EqualFold(strings.TrimSpace(sb.Mode), "required") {
		sbConfigured = false
		res.Issues = append(res.Issues, Issue{
			Area:        "sandbox",
			Message:     fmt.Sprintf("tool sandbox mode is %q, hardened profile requires %q", strings.TrimSpace(sb.Mode), "required"),
			Remediation: "Set security.sandbox.mode: required.",
		})
	}
	switch backend {
	case "process":
		if sb.ReadOnly != nil && !*sb.ReadOnly {
			sbConfigured = false
			res.Issues = append(res.Issues, Issue{
				Area:        "sandbox",
				Message:     "security.sandbox.read_only is false while hardened profile requires filesystem confinement",
				Remediation: "Remove security.sandbox.read_only or set it to true.",
			})
		}
		if !sb.DenyNetwork {
			sbConfigured = false
			res.Issues = append(res.Issues, Issue{
				Area:        "sandbox",
				Message:     "security.sandbox.deny_network is false while hardened profile requires network denial for tool subprocesses",
				Remediation: "Set security.sandbox.deny_network: true (Linux seccomp on amd64/arm64), or use the container backend, which runs with --network none.",
			})
		}
	case "container":
		if strings.TrimSpace(sb.Container.Image) == "" {
			sbConfigured = false
			res.Issues = append(res.Issues, Issue{
				Area:        "sandbox",
				Message:     "container sandbox backend has no local image configured",
				Remediation: "Set security.sandbox.container.image to an image already present locally.",
			})
		}
	default:
		sbConfigured = false
		res.Issues = append(res.Issues, Issue{
			Area:        "sandbox",
			Message:     fmt.Sprintf("unknown tool sandbox backend %q", sb.Backend),
			Remediation: "Use backend process or container.",
		})
	}
	if sbConfigured {
		details, err := probes.CheckSandbox(SandboxPolicy(sb))
		if err != nil {
			res.Issues = append(res.Issues, Issue{
				Area:        "sandbox",
				Message:     "tool sandbox host check failed: " + err.Error(),
				Remediation: "Use a host/kernel that provides Landlock and seccomp (Linux amd64/arm64), or install the container runtime and local image with the container backend.",
			})
		} else {
			res.SandboxDetails = details
		}
	}

	if strings.TrimSpace(scopePath) == "" {
		res.Issues = append(res.Issues, Issue{
			Area:        "scope",
			Message:     "no scope file configured (security.scope_file or -scope-file is required)",
			Remediation: "Set security.scope_file in config.yaml (relative paths resolve against the config directory) or pass -scope-file scope.yaml.",
		})
	} else {
		scope, err := toolguard.LoadScopeFile(scopePath)
		if err != nil {
			res.Issues = append(res.Issues, Issue{
				Area:        "scope",
				Message:     "scope file is not usable: " + err.Error(),
				Remediation: "Provide a readable, valid scope.yaml.",
			})
		} else {
			res.Scope = scope
			if !scope.FailClosed {
				res.Issues = append(res.Issues, Issue{
					Area:        "scope",
					Message:     "scope file has options.fail_closed: false; hardened profile requires fail_closed: true",
					Remediation: "Set options.fail_closed: true in the scope file.",
				})
			}
			if !scope.BlockCloudMetadata {
				res.Issues = append(res.Issues, Issue{
					Area:        "scope",
					Message:     "scope file has options.block_cloud_metadata: false; hardened profile requires block_cloud_metadata: true",
					Remediation: "Set options.block_cloud_metadata: true in the scope file.",
				})
			}
			if len(scope.InScopeCIDRs)+len(scope.InScopeDomains)+len(scope.InScopeURLs) == 0 {
				res.Issues = append(res.Issues, Issue{
					Area:        "scope",
					Message:     "scope file has no in_scope rules; hardened profile requires an explicit allowlist",
					Remediation: "Add at least one in_scope.cidrs, in_scope.domains or in_scope.urls entry.",
				})
			}
		}
	}
	return res
}

func defaultCheckSandbox(policy toolsandbox.Policy) (string, error) {
	backend := strings.ToLower(strings.TrimSpace(policy.Backend))
	if backend == "container" {
		runtimeName, err := toolsandbox.ProbeContainerRuntime(policy)
		if err != nil {
			return "", fmt.Errorf("tool sandbox: mode required but %w", err)
		}
		return fmt.Sprintf("container via %s image %s (--network none, read-only root, cap-drop ALL, no-new-privileges)", runtimeName, policy.Container.Image), nil
	}
	if err := toolsandbox.Validate(policy); err != nil {
		return "", err
	}
	readOnly := policy.ReadOnly == nil || *policy.ReadOnly
	var parts []string
	if readOnly {
		parts = append(parts, "read-only Landlock confinement")
	}
	if policy.DenyNetwork {
		parts = append(parts, "seccomp network denial (no sockets or io_uring)")
	}
	if policy.UID > 0 && policy.GID > 0 {
		parts = append(parts, fmt.Sprintf("uid/gid remap to %d:%d", policy.UID, policy.GID))
	}
	if len(parts) == 0 {
		parts = append(parts, "process backend")
	}
	return strings.Join(parts, " + "), nil
}

// IssueError joins issue messages into one actionable error.
func IssueError(issues []Issue) error {
	if len(issues) == 0 {
		return nil
	}
	msgs := make([]string, 0, len(issues))
	for _, issue := range issues {
		msgs = append(msgs, issue.Message)
	}
	return fmt.Errorf("hardened profile prerequisites unmet: %s", strings.Join(msgs, "; "))
}
