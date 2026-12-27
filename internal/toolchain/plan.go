package toolchain

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// Manager identifiers used in profile steps.
const (
	ManagerAPT  = "apt"
	ManagerDNF  = "dnf"
	ManagerAPK  = "apk"
	ManagerBrew = "brew"
	ManagerPip  = "pip"
	ManagerGo   = "go"
)

// Host describes the package managers available on the current machine.
type Host struct {
	Managers map[string]bool `json:"managers"`
	Root     bool            `json:"root"`
	Sudo     bool            `json:"sudo"`
}

// DetectHost inspects the machine with the supplied lookPath seam (defaults to
// exec.LookPath).
func DetectHost(lookPath func(string) (string, error)) Host {
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	h := Host{Managers: make(map[string]bool)}
	has := func(name string) bool {
		_, err := lookPath(name)
		return err == nil
	}
	h.Managers[ManagerAPT] = has("apt-get")
	h.Managers[ManagerDNF] = has("dnf")
	h.Managers[ManagerAPK] = has("apk")
	h.Managers[ManagerBrew] = has("brew")
	h.Managers[ManagerPip] = has("python3")
	h.Managers[ManagerGo] = has("go")
	h.Sudo = has("sudo")
	h.Root = os.Geteuid() == 0
	return h
}

// PlannedStep is one concrete installation command in a plan.
type PlannedStep struct {
	Manager   string   `json:"manager"`
	Command   []string `json:"command,omitempty"`
	Available bool     `json:"available"`
	Reason    string   `json:"reason,omitempty"`
	Root      bool     `json:"root,omitempty"`
}

// Display renders the command as a copy-pasteable line.
func (s PlannedStep) Display() string {
	if len(s.Command) == 0 {
		return ""
	}
	parts := make([]string, 0, len(s.Command))
	for _, arg := range s.Command {
		if strings.ContainsAny(arg, " \t'\"") {
			parts = append(parts, fmt.Sprintf("%q", arg))
		} else {
			parts = append(parts, arg)
		}
	}
	return strings.Join(parts, " ")
}

// Plan is the installation plan for one curated profile on a host.
type Plan struct {
	Profile     string            `json:"profile"`
	Name        string            `json:"name"`
	Description string            `json:"description"`
	Recipes     []string          `json:"recipes"`
	Licenses    map[string]string `json:"licenses"`
	Steps       []PlannedStep     `json:"steps"`
	Manual      []string          `json:"manual,omitempty"`
	Caveats     []string          `json:"caveats,omitempty"`
}

// BuildPlan renders the install commands for profile p on host h. Steps whose
// package manager is unavailable are kept with Available=false and a reason so
// the operator sees what was skipped instead of a silently partial plan.
func BuildPlan(p Profile, h Host) Plan {
	plan := Plan{
		Profile:     p.ID,
		Name:        p.Name,
		Description: p.Description,
		Recipes:     append([]string(nil), p.Recipes...),
		Licenses:    make(map[string]string, len(p.Licenses)),
		Manual:      append([]string(nil), p.Manual...),
		Caveats:     append([]string(nil), p.Caveats...),
	}
	for k, v := range p.Licenses {
		plan.Licenses[k] = v
	}
	if h.Managers == nil {
		h.Managers = map[string]bool{}
	}
	for _, step := range p.Steps {
		planned := PlannedStep{Manager: step.Manager, Root: step.Root}
		pkgs := append([]string(nil), step.Packages...)
		switch step.Manager {
		case ManagerAPT:
			if !h.Managers[ManagerAPT] {
				planned.Reason = "apt-get not found"
				break
			}
			prefix, ok := rootPrefix(h, step.Root)
			if !ok {
				planned.Reason = "requires root but sudo was not found"
				break
			}
			planned.Command = commandWithPrefix(prefix, "apt-get", "install", "-y", "--no-install-recommends")
			planned.Command = append(planned.Command, pkgs...)
			planned.Available = true
		case ManagerDNF:
			if !h.Managers[ManagerDNF] {
				planned.Reason = "dnf not found"
				break
			}
			prefix, ok := rootPrefix(h, step.Root)
			if !ok {
				planned.Reason = "requires root but sudo was not found"
				break
			}
			planned.Command = commandWithPrefix(prefix, "dnf", "install", "-y")
			planned.Command = append(planned.Command, pkgs...)
			planned.Available = true
		case ManagerAPK:
			if !h.Managers[ManagerAPK] {
				planned.Reason = "apk not found"
				break
			}
			prefix, ok := rootPrefix(h, step.Root)
			if !ok {
				planned.Reason = "requires root but sudo was not found"
				break
			}
			planned.Command = commandWithPrefix(prefix, "apk", "add", "--no-cache")
			planned.Command = append(planned.Command, pkgs...)
			planned.Available = true
		case ManagerBrew:
			if !h.Managers[ManagerBrew] {
				planned.Reason = "brew not found"
				break
			}
			planned.Command = append([]string{"brew", "install"}, pkgs...)
			planned.Available = true
		case ManagerPip:
			if !h.Managers[ManagerPip] {
				planned.Reason = "python3 not found"
				break
			}
			planned.Command = append([]string{"python3", "-m", "pip", "install", "--disable-pip-version-check"}, pkgs...)
			planned.Available = true
		case ManagerGo:
			if !h.Managers[ManagerGo] {
				planned.Reason = "go not found"
				break
			}
			planned.Command = append([]string{"go", "install"}, pkgs...)
			planned.Available = true
		default:
			planned.Reason = "unknown package manager " + step.Manager
		}
		plan.Steps = append(plan.Steps, planned)
	}
	return plan
}

func commandWithPrefix(prefix []string, args ...string) []string {
	cmd := make([]string, 0, len(prefix)+len(args))
	cmd = append(cmd, prefix...)
	cmd = append(cmd, args...)
	return cmd
}

func rootPrefix(h Host, needsRoot bool) ([]string, bool) {
	if !needsRoot || h.Root {
		return nil, true
	}
	if h.Sudo {
		return []string{"sudo"}, true
	}
	return nil, false
}

// Runner executes one command with a bounded context. Tests replace it with a
// fake that records commands and returns canned output.
type Runner func(ctx context.Context, name string, args ...string) (stdout, stderr string, err error)

// DefaultRunner executes a command directly (never through a shell), capturing
// at most 32 KiB of each output stream.
func DefaultRunner(ctx context.Context, name string, args ...string) (stdout, stderr string, err error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var outBuf, errBuf limitedBuffer
	outBuf.max = 32 << 10
	errBuf.max = 32 << 10
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	runErr := cmd.Run()
	return outBuf.String(), errBuf.String(), runErr
}

// StepResult is the outcome of executing one planned step.
type StepResult struct {
	Manager  string `json:"manager"`
	Command  string `json:"command"`
	Executed bool   `json:"executed"`
	Skipped  bool   `json:"skipped,omitempty"`
	OK       bool   `json:"ok"`
	Error    string `json:"error,omitempty"`
	Output   string `json:"output,omitempty"`
}

// Apply executes every available step in the plan. Unavailable steps are
// reported as skipped. Execution stops at the first failing step. Each step is
// bounded by perStepTimeout (default 5 minutes).
func Apply(ctx context.Context, plan Plan, runner Runner, perStepTimeout time.Duration) []StepResult {
	if runner == nil {
		runner = DefaultRunner
	}
	if perStepTimeout <= 0 {
		perStepTimeout = 5 * time.Minute
	}
	results := make([]StepResult, 0, len(plan.Steps))
	for _, step := range plan.Steps {
		line := step.Display()
		res := StepResult{Manager: step.Manager, Command: line}
		if !step.Available || len(step.Command) == 0 {
			res.Skipped = true
			res.Error = step.Reason
			results = append(results, res)
			continue
		}
		stepCtx, cancel := context.WithTimeout(ctx, perStepTimeout)
		stdout, stderr, err := runner(stepCtx, step.Command[0], step.Command[1:]...)
		cancel()
		res.Executed = true
		output := strings.TrimSpace(stdout)
		if stderr = strings.TrimSpace(stderr); stderr != "" {
			if output != "" {
				output += "\n"
			}
			output += stderr
		}
		if len(output) > 8<<10 {
			output = output[:8<<10] + "\n... (truncated)"
		}
		res.Output = output
		if err != nil {
			res.Error = err.Error()
			results = append(results, res)
			break
		}
		res.OK = true
		results = append(results, res)
	}
	return results
}

type limitedBuffer struct {
	buf bytes.Buffer
	max int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	remaining := b.max - b.buf.Len()
	if remaining > 0 {
		if len(p) > remaining {
			_, _ = b.buf.Write(p[:remaining])
		} else {
			_, _ = b.buf.Write(p)
		}
	}
	return len(p), nil
}

func (b *limitedBuffer) String() string { return b.buf.String() }
