// Package toolsandbox provides an ephemeral, per-run sandbox for the tools a
// run executes.
//
// A run shells out to a great deal of third-party tooling — scanners, exploit
// frameworks, one-off scripts — as the same user that runs Kestrel, with the
// same access to the host and the engagement workspace. The sandbox gives every
// run a fresh, throwaway working directory and, where the host supports it,
// confines the tools and everything they spawn to read-only access everywhere
// except that directory, so a tool cannot modify the operator's files or the
// host. It never changes what a tool is asked to do; it only narrows what the
// tool is able to reach.
//
// Two mechanisms are composed, strongest last:
//
//   - an ephemeral working directory created per run and removed when the run
//     ends, so scratch files are cleaned up with the run and never accumulate;
//   - a Landlock read-only confinement (Linux 5.13+) applied to the tool and its
//     whole process tree before it starts, leaving the ephemeral directory (and
//     any operator-declared writable directory) as the only place a tool may
//     write;
//   - an optional uid/gid remap that drops the tool to an unprivileged identity
//     when the platform is privileged enough to do so.
//
// The zero value of everything here is inert: with the sandbox off it creates
// nothing and changes no command. `required` mode fails closed at start-up when
// a host cannot provide the confinement it was asked for, so a deployment never
// believes it is sandboxed when it is not.
package toolsandbox

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

// Mode selects whether and how firmly a sandbox is applied.
type Mode string

const (
	// ModeOff disables the sandbox entirely; nothing is created and no command
	// is changed.
	ModeOff Mode = "off"
	// ModeAuto applies whatever isolation the host supports and reports what it
	// could not apply, without failing the run.
	ModeAuto Mode = "auto"
	// ModeRequired fails closed at start-up when the requested confinement
	// cannot be applied, so the sandbox is never silently weaker than asked.
	ModeRequired Mode = "required"
)

// Level reports how strongly a sandbox is really enforced, as opposed to how
// strongly it was requested. It is what `kestrel doctor` and the log line show,
// so an operator can tell a read-only confinement from a bare working
// directory.
type Level string

const (
	// LevelNone means no sandbox is active.
	LevelNone Level = "none"
	// LevelDir means only the ephemeral working directory is in force; the host
	// provides no filesystem confinement.
	LevelDir Level = "dir"
	// LevelReadOnly means the tool tree is confined to read-only access outside
	// the ephemeral directory (Landlock).
	LevelReadOnly Level = "read-only"
	// LevelFull means the read-only confinement is in force and the tool runs as
	// a remapped, unprivileged identity.
	LevelFull Level = "full"
	// LevelContainer means the tool runs in a per-command container created by
	// the configured OCI runtime with no network, a read-only root filesystem,
	// dropped capabilities and resource limits.
	LevelContainer Level = "container"
)

// Policy is the operator-facing configuration for the sandbox. Its zero value
// disables the sandbox.
type Policy struct {
	// Mode is off, auto or required.
	Mode string `yaml:"mode,omitempty" json:"mode,omitempty"`
	// Backend selects what applies the sandbox: "process" (default: ephemeral
	// directory, Landlock read-only confinement and optional uid/gid remap) or
	// "container" (each command runs in a throwaway container through the
	// configured OCI runtime).
	Backend string `yaml:"backend,omitempty" json:"backend,omitempty"`
	// Container configures the container backend. It is ignored unless Backend
	// is "container".
	Container ContainerPolicy `yaml:"container,omitempty" json:"container,omitempty"`
	// Root is the parent directory the per-run ephemeral directories are created
	// under. Empty defaults to a `kestrel-tool-sandbox` directory in the OS temp
	// directory.
	Root string `yaml:"root,omitempty" json:"root,omitempty"`
	// WritableDirs are extra directories a tool may write to, in addition to its
	// ephemeral working directory. They exist for the odd tool that insists on a
	// fixed output location; each is declared explicitly rather than the whole
	// filesystem being left writable.
	WritableDirs []string `yaml:"writable_dirs,omitempty" json:"writable_dirs,omitempty"`
	// ReadOnly enables the read-only filesystem confinement. Defaults to true
	// whenever the sandbox is on, because a working directory a tool can leave
	// while writing anywhere else is not isolation.
	ReadOnly *bool `yaml:"read_only,omitempty" json:"read_only,omitempty"`
	// DenyNetwork denies all network-related system calls to the tool and every
	// process it spawns, using a seccomp BPF filter on Linux amd64/arm64. The
	// filter blocks socket creation (TCP, UDP, raw and Unix), socketpair,
	// bind/listen/accept/connect, send/receive/shutdown and io_uring, so an
	// external tool cannot open or use a socket even when it tries to background
	// a child. It is enforced by the route only when the sandbox is on; the
	// container backend always runs with --network none.
	DenyNetwork bool `yaml:"deny_network,omitempty" json:"deny_network,omitempty"`
	// UID and GID, when both are greater than zero, drop the tool to that
	// unprivileged identity. This needs the privilege to change identity; a host
	// without it leaves the remap unenforced (or fails, in required mode).
	UID int `yaml:"uid,omitempty" json:"uid,omitempty"`
	GID int `yaml:"gid,omitempty" json:"gid,omitempty"`
}

// ContainerPolicy configures the optional container execution backend. Every
// container runs with --network none, a read-only root filesystem, all Linux
// capabilities dropped, no-new-privileges, a writable tmpfs at /tmp, a bind
// mounted ephemeral /work directory, explicit resource limits and only a small
// allowlist of environment variables. An image must already be present locally:
// the runtime is invoked with --pull=never.
type ContainerPolicy struct {
	// Runtime is auto (default; tries docker then podman), docker or podman.
	Runtime string `yaml:"runtime,omitempty" json:"runtime,omitempty"`
	// Image is the local container image used for each command. Required when
	// the container backend is enabled.
	Image string `yaml:"image,omitempty" json:"image,omitempty"`
	// MemoryMB is the per-container memory limit; default 512, maximum 1048576.
	MemoryMB int `yaml:"memory_mb,omitempty" json:"memory_mb,omitempty"`
	// CPUs is the per-container CPU quota; default 1, maximum 256.
	CPUs float64 `yaml:"cpus,omitempty" json:"cpus,omitempty"`
	// PidsLimit bounds processes inside the container; default 256, maximum 65535.
	PidsLimit int `yaml:"pids_limit,omitempty" json:"pids_limit,omitempty"`
	// User is the numeric uid or uid:gid the command runs as inside the
	// container; default 65534:65534. Set it to match the owner of a writable
	// directory, or 0:0 for images that require root inside the container.
	User string `yaml:"user,omitempty" json:"user,omitempty"`
}

// readOnly reports whether the read-only confinement is requested, defaulting on
// whenever the sandbox is not off.
func (p Policy) readOnly() bool {
	if p.ReadOnly == nil {
		return true
	}
	return *p.ReadOnly
}

// remap reports whether a uid/gid remap is requested.
func (p Policy) remap() bool {
	return p.UID > 0 && p.GID > 0
}

// denyNetwork reports whether tool-subprocess network denial is requested.
func (p Policy) denyNetwork() bool {
	return p.DenyNetwork
}

// enabled reports whether the sandbox does anything at all.
func (p Policy) enabled() bool {
	return p.Mode == string(ModeAuto) || p.Mode == string(ModeRequired)
}

// required reports whether the sandbox must fail closed when it cannot be fully
// applied.
func (p Policy) required() bool {
	return p.Mode == string(ModeRequired)
}

// normalize validates a policy and fills in its defaults. An unknown mode is an
// error rather than a silent downgrade to off, so a typo cannot leave a
// deployment believing it is sandboxed when it is not.
func normalize(p Policy) (Policy, error) {
	switch strings.ToLower(strings.TrimSpace(p.Mode)) {
	case "", "off":
		p.Mode = string(ModeOff)
	case "auto":
		p.Mode = string(ModeAuto)
	case "required":
		p.Mode = string(ModeRequired)
	default:
		return p, fmt.Errorf("invalid tool sandbox mode %q (want off, auto or required)", p.Mode)
	}
	if p.UID < 0 || p.GID < 0 {
		return p, fmt.Errorf("tool sandbox uid/gid must not be negative")
	}
	if (p.UID > 0) != (p.GID > 0) {
		return p, fmt.Errorf("tool sandbox needs both uid and gid to remap identity, not one")
	}
	switch strings.ToLower(strings.TrimSpace(p.Backend)) {
	case "", "process":
		p.Backend = "process"
	case "container":
		p.Backend = "container"
	default:
		return p, fmt.Errorf("invalid tool sandbox backend %q (want process or container)", p.Backend)
	}
	if p.Root == "" && p.enabled() {
		p.Root = filepath.Join(os.TempDir(), "kestrel-tool-sandbox")
	}
	p.WritableDirs = cleanDirs(p.WritableDirs)
	if p.enabled() && p.Backend == "container" {
		if err := normalizeContainerPolicy(&p); err != nil {
			return p, err
		}
	}
	return p, nil
}

// normalizeContainerPolicy validates the container backend fields and fills in
// defaults. It also rejects mount sources that contain characters the runtime's
// -v parser treats specially, so a configured path cannot inject extra mount
// options.
func normalizeContainerPolicy(p *Policy) error {
	switch strings.ToLower(strings.TrimSpace(p.Container.Runtime)) {
	case "", "auto":
		p.Container.Runtime = "auto"
	case "docker", "podman":
		p.Container.Runtime = strings.ToLower(strings.TrimSpace(p.Container.Runtime))
	default:
		return fmt.Errorf("invalid container sandbox runtime %q (want auto, docker or podman)", p.Container.Runtime)
	}
	image := strings.TrimSpace(p.Container.Image)
	if image == "" {
		return fmt.Errorf("container sandbox needs container.image")
	}
	if len(image) > 255 || image[0] == '-' {
		return fmt.Errorf("invalid container image reference")
	}
	for _, r := range image {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '.', r == '_', r == '-', r == '/', r == ':', r == '@':
		default:
			return fmt.Errorf("invalid character in container image reference")
		}
	}
	p.Container.Image = image
	if p.Container.MemoryMB == 0 {
		p.Container.MemoryMB = 512
	}
	if p.Container.MemoryMB < 16 || p.Container.MemoryMB > 1048576 {
		return fmt.Errorf("container sandbox memory_mb must be between 16 and 1048576")
	}
	if p.Container.CPUs == 0 {
		p.Container.CPUs = 1
	}
	if math.IsNaN(p.Container.CPUs) || math.IsInf(p.Container.CPUs, 0) || p.Container.CPUs < 0 || p.Container.CPUs > 256 {
		return fmt.Errorf("container sandbox cpus must be between 0 and 256")
	}
	if p.Container.PidsLimit == 0 {
		p.Container.PidsLimit = 256
	}
	if p.Container.PidsLimit < 1 || p.Container.PidsLimit > 65535 {
		return fmt.Errorf("container sandbox pids_limit must be between 1 and 65535")
	}
	user := strings.TrimSpace(p.Container.User)
	if user == "" {
		user = "65534:65534"
	}
	if !validContainerUser(user) {
		return fmt.Errorf("container sandbox user must be a numeric uid or uid:gid")
	}
	p.Container.User = user
	absRoot, err := filepath.Abs(p.Root)
	if err != nil {
		return fmt.Errorf("container sandbox root: %w", err)
	}
	p.Root = absRoot
	if err := validateMountSource(p.Root); err != nil {
		return fmt.Errorf("container sandbox root: %w", err)
	}
	for _, d := range p.WritableDirs {
		if err := validateMountSource(d); err != nil {
			return fmt.Errorf("container sandbox writable_dirs: %w", err)
		}
	}
	return nil
}

func validContainerUser(user string) bool {
	parts := strings.Split(user, ":")
	if len(parts) < 1 || len(parts) > 2 {
		return false
	}
	for _, part := range parts {
		if part == "" {
			return false
		}
		v, err := strconv.ParseUint(part, 10, 32)
		if err != nil || v > 4294967294 {
			return false
		}
	}
	return true
}

func validateMountSource(p string) error {
	if p == "" || !filepath.IsAbs(p) {
		return fmt.Errorf("path %q must be absolute", p)
	}
	if strings.ContainsAny(p, ":,\x00\r\n") {
		return fmt.Errorf("path %q contains characters not allowed in a bind mount", p)
	}
	return nil
}

// cleanDirs drops empty entries from a directory list, resolves each to an
// absolute path and removes duplicates while keeping order, so two spellings of
// the same directory do not become two rules.
func cleanDirs(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, d := range in {
		d = strings.TrimSpace(d)
		if d == "" {
			continue
		}
		if abs, err := filepath.Abs(d); err == nil {
			d = abs
		}
		if _, ok := seen[d]; ok {
			continue
		}
		seen[d] = struct{}{}
		out = append(out, d)
	}
	return out
}

var configured = struct {
	sync.RWMutex
	policy Policy
}{}

// Validate checks a policy against this host, failing closed in required mode
// when the requested confinement or network denial cannot be applied. It does
// not change the process-wide configured policy, so doctor and preflight checks
// can probe a deployment without arming or disarming the sandbox.
func Validate(p Policy) error {
	p, err := normalize(p)
	if err != nil {
		return err
	}
	if !p.required() {
		return nil
	}
	if p.enabled() && p.Backend == "container" {
		if _, err := ProbeContainerRuntime(p); err != nil {
			return fmt.Errorf("tool sandbox: mode required but %w", err)
		}
		return nil
	}
	if p.readOnly() && !landlockSupported() {
		return fmt.Errorf("tool sandbox: mode required but read-only confinement (landlock) is unavailable on this host")
	}
	if p.denyNetwork() && !networkDenySupported() {
		return fmt.Errorf("tool sandbox: mode required but network denial (seccomp on Linux amd64/arm64) is unavailable on this host")
	}
	if p.remap() && !credentialPermitted() {
		return fmt.Errorf("tool sandbox: mode required but uid/gid remap needs privilege this process does not have")
	}
	return nil
}

// Configure validates a policy and records it for the process, failing closed
// when required mode asks for confinement the host cannot provide. It is called
// once at start-up, mirroring the process-isolation configuration, so a
// misconfiguration is caught before any run is accepted rather than at the first
// tool call.
func Configure(p Policy) error {
	p, err := normalize(p)
	if err != nil {
		return err
	}
	if err := Validate(p); err != nil {
		return err
	}
	configured.Lock()
	configured.policy = p
	configured.Unlock()
	return nil
}

// Configured returns the policy recorded by Configure; the zero value (off)
// until it is called.
func Configured() Policy {
	configured.RLock()
	defer configured.RUnlock()
	return configured.policy
}

// Required reports whether the process-wide configured policy is in required
// mode, so shell choke points can refuse commands they cannot sandbox rather
// than running them outside a managed run.
func Required() bool {
	configured.RLock()
	defer configured.RUnlock()
	return configured.policy.required()
}
