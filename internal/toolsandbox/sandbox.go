package toolsandbox

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// HelperCommand is the hidden subcommand Kestrel re-executes itself with to
// apply the sandbox immediately before a tool starts. It is checked at the very
// top of main, before any configuration or logging, so the helper costs nothing
// and cannot be confused with a real subcommand.
const HelperCommand = "__kestrel_tool_sandbox"

// defaultDevices are the character devices a tool almost always writes to —
// most commonly `> /dev/null`. The read-only confinement grants writes to the
// filesystem at large nowhere else, so without these an ordinary redirection
// would fail; each is granted write access only, never creation.
var defaultDevices = []string{
	"/dev/null",
	"/dev/zero",
	"/dev/full",
	"/dev/tty",
	"/dev/urandom",
	"/dev/random",
}

// Sandbox is one run's ephemeral tool sandbox. It owns the run's working
// directory and knows how strongly its confinement is enforced.
type Sandbox struct {
	policy      Policy
	id          string
	dir         string
	readOnly    bool
	remap       bool
	networkDeny bool

	mu             sync.Mutex
	closed         bool
	container      *containerRuntime
	containerSeq   int
	containerNames []string
}

// counters are process-wide, read-only diagnostics: how many sandboxes have been
// built and how many tool commands have been prepared through one.
var (
	built  atomic.Int64
	preps  atomic.Int64
	closed atomic.Int64
)

// Stats reports how many sandboxes have been built, how many commands prepared
// and how many closed since process start. It backs the doctor check and tests.
func Stats() (builtCount, preparedCount, closedCount int64) {
	return built.Load(), preps.Load(), closed.Load()
}

// New builds a sandbox for one run using the process-wide configured policy. It
// is safe to call with the sandbox off: it returns an inert Sandbox that changes
// nothing. runID names the ephemeral directory and need not be unique-safe; it
// is sanitized.
func New(runID string) (*Sandbox, error) {
	return newWithPolicy(Configured(), runID)
}

func newWithPolicy(policy Policy, runID string) (*Sandbox, error) {
	p, err := normalize(policy)
	if err != nil {
		return nil, err
	}
	sb := &Sandbox{policy: p, id: sanitize(runID)}
	if !p.enabled() {
		return sb, nil
	}
	if p.Backend == "container" {
		runtime, resolveErr := resolveForSandbox(p)
		if resolveErr == nil {
			if err := newContainerSandbox(p, sb, runtime); err != nil {
				return nil, sb.abort(err)
			}
			built.Add(1)
			return sb, nil
		}
		if p.required() {
			return nil, sb.abort(resolveErr)
		}
		// auto degrades to the host-process backend with the ephemeral
		// directory and whatever confinement the host supports.
	}
	dir := filepath.Join(p.Root, sb.id)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("tool sandbox: create %s: %w", dir, err)
	}
	sb.dir = dir
	if p.readOnly() {
		if landlockSupported() {
			sb.readOnly = true
		} else if p.required() {
			return nil, sb.abort(errors.New("read-only confinement (landlock) is unavailable on this host"))
		}
	}
	if p.denyNetwork() {
		if networkDenySupported() {
			sb.networkDeny = true
		} else if p.required() {
			return nil, sb.abort(errors.New("network denial (seccomp on Linux amd64/arm64) is unavailable on this host"))
		}
	}
	if p.remap() {
		if credentialPermitted() {
			if err := sb.prepareRemap(); err != nil {
				return nil, sb.abort(err)
			}
			sb.remap = true
		} else if p.required() {
			return nil, sb.abort(errors.New("uid/gid remap needs privilege this process does not have"))
		}
	}
	built.Add(1)
	return sb, nil
}

// abort removes a half-built sandbox's directory and returns the error, so a
// refused sandbox never leaves an orphan directory behind.
func (s *Sandbox) abort(reason error) error {
	if s.dir != "" {
		_ = os.RemoveAll(s.dir)
		s.dir = ""
	}
	return fmt.Errorf("tool sandbox: %w", reason)
}

// prepareRemap makes the ephemeral directory reachable and writable by the
// identity the tool will run as. It is only called when the remap is permitted.
func (s *Sandbox) prepareRemap() error {
	if s.dir == "" {
		return nil
	}
	// The remapped identity must be able to traverse into its own working
	// directory, but the managed root was created private to this process. Make
	// it traversable (neither listable nor writable) for the remap; the
	// ephemeral directory itself is then handed to the tool's identity.
	if err := os.Chmod(s.policy.Root, 0o711); err != nil {
		return fmt.Errorf("chmod %s: %w", s.policy.Root, err)
	}
	if err := os.Chown(s.dir, s.policy.UID, s.policy.GID); err != nil {
		return fmt.Errorf("chown %s: %w", s.dir, err)
	}
	return nil
}

// Dir is the run's ephemeral working directory, or empty when the sandbox is
// off.
func (s *Sandbox) Dir() string {
	if s == nil {
		return ""
	}
	return s.dir
}

// Level reports how strongly this sandbox is really enforced.
func (s *Sandbox) Level() Level {
	if s == nil || s.dir == "" {
		return LevelNone
	}
	switch {
	case s.container != nil:
		return LevelContainer
	case s.readOnly && s.remap:
		return LevelFull
	case s.readOnly:
		return LevelReadOnly
	default:
		return LevelDir
	}
}

// NetworkDenied reports whether tool subprocesses prepared by this sandbox have
// all network system calls denied: always true for the container backend (which
// runs with --network none), and true for the process backend when the seccomp
// filter is actually installed. It is false when network denial was requested
// but could not be applied in auto mode.
func (s *Sandbox) NetworkDenied() bool {
	if s == nil || s.dir == "" {
		return false
	}
	if s.container != nil {
		return true
	}
	return s.networkDeny
}

// NetworkDenyRequested reports whether the configured policy asked for network
// denial, regardless of whether this host could enforce it.
func (s *Sandbox) NetworkDenyRequested() bool {
	if s == nil {
		return false
	}
	return s.policy.DenyNetwork || (s.container != nil)
}

// Prepare adapts a command that is about to start so it runs inside the
// sandbox: its working directory defaults to the ephemeral directory (a tool
// that already chose one keeps it), its temporary directory is pointed at the
// ephemeral directory so a tool that honors TMPDIR writes scratch files where it
// is allowed to, it is dropped to the remapped identity when one is configured,
// and it is wrapped so the read-only confinement is applied to the whole process
// tree before the real tool executes. An inert sandbox changes nothing.
func (s *Sandbox) Prepare(cmd *exec.Cmd) error {
	if s == nil || s.dir == "" || cmd == nil {
		return nil
	}
	if s.container != nil {
		return s.prepareContainer(cmd)
	}
	if cmd.Dir == "" {
		cmd.Dir = s.dir
	}
	if cmd.Env == nil {
		cmd.Env = os.Environ()
	}
	cmd.Env = append(cmd.Env, "TMPDIR="+s.dir, "TMP="+s.dir, "TEMP="+s.dir)
	if s.remap {
		applyCredential(cmd, s.policy.UID, s.policy.GID)
	}
	if s.readOnly || s.networkDeny {
		if err := s.wrap(cmd); err != nil {
			return err
		}
	}
	preps.Add(1)
	return nil
}

// wrap rewrites the command to run through the in-binary sandbox helper, which
// applies the Landlock ruleset and then execs the original program in place (so
// the process id, and therefore the process-group and cgroup containment the
// process guard already established, are unchanged).
func (s *Sandbox) wrap(cmd *exec.Cmd) error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("tool sandbox: locate own executable: %w", err)
	}
	spec, err := encodeSpec(s.spec())
	if err != nil {
		return err
	}
	origPath := cmd.Path
	origArgs := cmd.Args
	args := make([]string, 0, len(origArgs)+4)
	args = append(args, exe, HelperCommand, spec, origPath)
	if len(origArgs) > 0 {
		args = append(args, origArgs...)
	} else {
		args = append(args, origPath)
	}
	cmd.Path = exe
	cmd.Args = args
	return nil
}

// Close removes the ephemeral directory. It is idempotent and safe on a nil or
// inert sandbox.
func (s *Sandbox) Close() error {
	if s == nil || s.dir == "" {
		return nil
	}
	s.mu.Lock()
	s.closed = true
	runtime := s.container
	names := append([]string(nil), s.containerNames...)
	s.containerNames = nil
	dir := s.dir
	s.dir = ""
	s.mu.Unlock()
	closed.Add(1)
	s.removeContainers(runtime, names)
	if err := os.RemoveAll(dir); err != nil {
		return fmt.Errorf("tool sandbox: remove %s: %w", dir, err)
	}
	return nil
}

// Describe returns a one-line human summary of what is enforced, for a log line
// or a doctor detail.
func (s *Sandbox) Describe() string {
	if s == nil {
		return "off"
	}
	switch s.Level() {
	case LevelContainer:
		runtimeName := ""
		if s.container != nil {
			runtimeName = s.container.name
		}
		return fmt.Sprintf("container via %s image %s (network none, read-only root, cap-drop ALL, %d MiB, %s CPUs, pids %d, user %s) in %s",
			runtimeName, s.policy.Container.Image, s.policy.Container.MemoryMB,
			strconv.FormatFloat(s.policy.Container.CPUs, 'f', -1, 64), s.policy.Container.PidsLimit,
			s.policy.Container.User, s.dir)
	case LevelFull:
		return fmt.Sprintf("read-only confinement + uid/gid remap (%d:%d) in %s%s", s.policy.UID, s.policy.GID, s.dir, s.networkSummary())
	case LevelReadOnly:
		return fmt.Sprintf("read-only confinement, writable only in %s%s", s.writableSummary(), s.networkSummary())
	case LevelDir:
		base := fmt.Sprintf("ephemeral working directory only (%s)", s.dir)
		if !s.networkDeny {
			base += "; no filesystem confinement on this host"
		}
		return base + s.networkSummary()
	default:
		return "off"
	}
}

// networkSummary describes process-backend network denial honestly, including
// the auto-mode case where it was requested but the host could not enforce it.
func (s *Sandbox) networkSummary() string {
	if s.networkDeny {
		return "; network denied to tool subprocesses (seccomp: no sockets or io_uring)"
	}
	if s.policy.DenyNetwork {
		return "; network denial requested but unavailable on this host (auto mode did not enforce it)"
	}
	return ""
}

// writableSummary lists the directories a tool may write to, for Describe.
func (s *Sandbox) writableSummary() string {
	dirs := make([]string, 0, len(s.policy.WritableDirs)+1)
	if s.dir != "" {
		dirs = append(dirs, s.dir)
	}
	dirs = append(dirs, s.policy.WritableDirs...)
	return strings.Join(dirs, ", ")
}

// spec is the ruleset a tool subprocess is confined by, encoded into the helper
// invocation. Paths only: never anything secret.
type spec struct {
	ReadOnly    []string `json:"ro,omitempty"`
	Writable    []string `json:"rw,omitempty"`
	Devices     []string `json:"dev,omitempty"`
	EnforceFS   bool     `json:"fs,omitempty"`
	DenyNetwork bool     `json:"net,omitempty"`
}

// spec builds the ruleset for this sandbox from the configured policy.
func (s *Sandbox) spec() spec {
	var sp spec
	if s.readOnly {
		sp.EnforceFS = true
		sp.ReadOnly = []string{"/"}
		sp.Writable = make([]string, 0, len(s.policy.WritableDirs)+1)
		if s.dir != "" {
			sp.Writable = append(sp.Writable, s.dir)
		}
		sp.Writable = append(sp.Writable, s.policy.WritableDirs...)
		for _, d := range defaultDevices {
			if _, err := os.Stat(d); err == nil {
				sp.Devices = append(sp.Devices, d)
			}
		}
	}
	sp.DenyNetwork = s.networkDeny
	return sp
}

func encodeSpec(sp spec) (string, error) {
	raw, err := json.Marshal(sp)
	if err != nil {
		return "", fmt.Errorf("tool sandbox: encode ruleset: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func decodeSpec(s string) (spec, error) {
	var sp spec
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return sp, fmt.Errorf("tool sandbox: decode ruleset: %w", err)
	}
	if err := json.Unmarshal(raw, &sp); err != nil {
		return sp, fmt.Errorf("tool sandbox: parse ruleset: %w", err)
	}
	return sp, nil
}

// sanitize turns a run id into a single safe path element.
func sanitize(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "run"
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteRune('_')
		}
	}
	out := strings.Trim(b.String(), "_")
	if out == "" {
		return "run"
	}
	if len(out) > 128 {
		out = out[:128]
	}
	return out
}

// RunHelper is the entry point of the hidden helper subcommand. args is
// os.Args[2:]: the encoded ruleset, the target program path, then the target's
// own argv. It applies the sandbox to itself and replaces its image with the
// target, so the target and everything it spawns inherit the confinement. It
// returns a process exit code.
func RunHelper(args []string) int {
	if len(args) < 2 {
		fmt.Fprintln(os.Stderr, "tool-sandbox: usage: <ruleset> <target> [args...]")
		return 2
	}
	sp, err := decodeSpec(args[0])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	target := args[1]
	argv := args[2:]
	if len(argv) == 0 {
		argv = []string{target}
	}
	// A seccomp and/or Landlock restriction applies to the calling thread, and
	// the Go runtime can migrate a goroutine between OS threads. Pin this
	// goroutine so the restriction is installed on the same thread that execs
	// the target; exec then replaces the process image and the restriction is
	// inherited by the target and every child it spawns.
	runtime.LockOSThread()
	if err := applySandbox(sp); err != nil {
		fmt.Fprintf(os.Stderr, "tool-sandbox: %v\n", err)
		return 2
	}
	if err := execTarget(target, argv); err != nil {
		fmt.Fprintf(os.Stderr, "tool-sandbox: exec %s: %v\n", target, err)
		return 127
	}
	return 0
}

// errUnsupported is returned on a host that cannot apply the confinement. It is
// only reachable if the helper is invoked on such a host, which wrapping never
// does.
var errUnsupported = errors.New("tool sandbox: confinement is not supported on this platform")

// Supported reports whether this host can enforce the read-only confinement, so
// a caller (a doctor check, a safety invariant) can tell an enforced sandbox
// from a working-directory-only one.
func Supported() bool { return landlockSupported() }

// NetworkDenySupported reports whether this host can deny all network system
// calls to tool subprocesses with the seccomp filter (Linux amd64/arm64).
func NetworkDenySupported() bool { return networkDenySupported() }

// RemapPermitted reports whether this process may change a child's identity, so
// a caller can tell a real uid/gid remap from a requested one that cannot be
// applied.
func RemapPermitted() bool { return credentialPermitted() }
