package toolsandbox

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// containerRuntime is a resolved OCI runtime executable.
type containerRuntime struct {
	name string
	path string
}

// ResolveContainerRuntime resolves the configured container runtime executable.
// Preferred may be "", "auto", "docker" or "podman"; auto tries docker first,
// then podman. The returned name is the logical runtime name and path is the
// absolute executable path.
func ResolveContainerRuntime(preferred string) (name, execPath string, err error) {
	switch strings.ToLower(strings.TrimSpace(preferred)) {
	case "", "auto":
		for _, candidate := range []string{"docker", "podman"} {
			if found, lookErr := exec.LookPath(candidate); lookErr == nil {
				return candidate, found, nil
			}
		}
		return "", "", errors.New("container runtime docker or podman is unavailable")
	case "docker", "podman":
		runtimeName := strings.ToLower(strings.TrimSpace(preferred))
		found, lookErr := exec.LookPath(runtimeName)
		if lookErr != nil {
			return "", "", fmt.Errorf("container runtime %s is unavailable", runtimeName)
		}
		return runtimeName, found, nil
	default:
		return "", "", fmt.Errorf("invalid container runtime %q", preferred)
	}
}

// resolveForSandbox resolves the runtime for a normalized policy.
func resolveForSandbox(p Policy) (containerRuntime, error) {
	name, execPath, err := ResolveContainerRuntime(p.Container.Runtime)
	if err != nil {
		return containerRuntime{}, err
	}
	return containerRuntime{name: name, path: execPath}, nil
}

// newContainerSandbox creates the container-backed sandbox directory. The
// ephemeral directory is mounted at /work, so it is made traversable and
// writable for the default unprivileged container user (the parent root stays
// private). The configured writable directories and any explicit workdir are
// bind-mounted separately.
func newContainerSandbox(p Policy, sb *Sandbox, runtime containerRuntime) error {
	dir := filepath.Join(p.Root, sb.id)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("tool sandbox: create %s: %w", dir, err)
	}
	if err := os.Chmod(dir, 0o777); err != nil {
		_ = os.RemoveAll(dir)
		return fmt.Errorf("tool sandbox: chmod %s: %w", dir, err)
	}
	sb.dir = dir
	sb.container = &runtime
	return nil
}

// containerEnv returns the only environment variables passed into a container.
// Host credentials and arbitrary variables are deliberately not forwarded.
func containerEnv() []string {
	env := []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME=/tmp",
		"TMPDIR=/tmp",
		"TMP=/tmp",
		"TEMP=/tmp",
	}
	host := make(map[string]string)
	for _, kv := range os.Environ() {
		if i := strings.IndexByte(kv, '='); i > 0 {
			host[kv[:i]] = kv[i+1:]
		}
	}
	for _, name := range []string{"LANG", "LC_ALL", "TZ", "TERM"} {
		value := host[name]
		if value == "" || len(value) > 256 {
			continue
		}
		value = strings.ReplaceAll(value, "\n", "")
		value = strings.ReplaceAll(value, "\r", "")
		value = strings.ReplaceAll(value, "\x00", "")
		if value != "" {
			env = append(env, name+"="+value)
		}
	}
	return env
}

// runtimeCLIEnv scrubs the environment of the container runtime client itself
// down to the variables it needs to locate its daemon/socket and temporary
// files. Host secrets are not inherited by the runtime CLI or the container.
func runtimeCLIEnv(dir string) []string {
	host := make(map[string]string)
	for _, kv := range os.Environ() {
		if i := strings.IndexByte(kv, '='); i > 0 {
			host[kv[:i]] = kv[i+1:]
		}
	}
	env := make([]string, 0, 8)
	add := func(name string) {
		if value := host[name]; value != "" && !strings.ContainsAny(value, "\x00\r\n") {
			env = append(env, name+"="+value)
		}
	}
	add("PATH")
	add("HOME")
	add("XDG_RUNTIME_DIR")
	add("DOCKER_HOST")
	add("CONTAINER_HOST")
	if dir != "" {
		env = append(env, "TMPDIR="+dir)
	}
	return env
}

func (s *Sandbox) runtimeCLIEnv() []string {
	return runtimeCLIEnv(s.dir)
}

const containerProbeTimeout = 10 * time.Second

// ProbeContainerRuntime resolves the configured OCI runtime, confirms that it
// can be reached and that the configured image is already present locally. It
// uses the same scrubbed runtime-client environment and a bounded timeout as
// real command preparation, so a missing daemon or a pull-less image mistake is
// caught before a required-mode deployment claims it is sandboxed. The returned
// name is the logical runtime ("docker" or "podman").
func ProbeContainerRuntime(policy Policy) (string, error) {
	p, err := normalize(policy)
	if err != nil {
		return "", err
	}
	if p.Backend != "container" {
		return "", errors.New("container sandbox backend is not selected")
	}
	runtime, err := resolveForSandbox(p)
	if err != nil {
		return "", err
	}
	tmpDir := ""
	if info, statErr := os.Stat(p.Root); statErr == nil && info.IsDir() {
		tmpDir = p.Root
	}
	if err := inspectContainerImage(runtime, p.Container.Image, tmpDir); err != nil {
		return "", err
	}
	return runtime.name, nil
}

// inspectContainerImage verifies that the configured local image exists and
// that the runtime daemon answers. The runtime is invoked with the scrubbed
// client environment and never gets a chance to pull.
func inspectContainerImage(runtime containerRuntime, image, tmpDir string) error {
	ctx, cancel := context.WithTimeout(context.Background(), containerProbeTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, runtime.path, "image", "inspect", image)
	cmd.Env = runtimeCLIEnv(tmpDir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("container runtime %s timed out checking local image %q", runtime.name, image)
		}
		detail := boundedProbeOutput(out)
		if detail != "" {
			return fmt.Errorf("container runtime %s could not verify local image %q (daemon unreachable or image missing): %s", runtime.name, image, detail)
		}
		return fmt.Errorf("container runtime %s could not verify local image %q (daemon unreachable or image missing)", runtime.name, image)
	}
	return nil
}

// boundedProbeOutput turns runtime diagnostics into a single short line for an
// error or doctor detail.
func boundedProbeOutput(out []byte) string {
	s := strings.Join(strings.Fields(string(out)), " ")
	if r := []rune(s); len(r) > 240 {
		s = string(r[:240]) + "..."
	}
	return s
}

// prepareContainer rewrites a command to execute through the container runtime
// with strict isolation flags.
func (s *Sandbox) prepareContainer(cmd *exec.Cmd) error {
	if s.container == nil {
		return errors.New("tool sandbox: container runtime is not initialized")
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return errors.New("tool sandbox: sandbox is closed")
	}
	seq := s.containerSeq
	s.containerSeq++
	name := fmt.Sprintf("kestrel-sbx-%s-%d", s.id, seq)
	s.containerNames = append(s.containerNames, name)
	s.mu.Unlock()

	containerWorkdir := "/work"
	mounts := []string{"-v", s.dir + ":/work:rw"}
	// If the caller chose a working directory inside the ephemeral sandbox,
	// translate it to /work/...; an outside directory is mounted read-only so it
	// can be read but not modified.
	if cmd.Dir != "" {
		workDir := cmd.Dir
		if !filepath.IsAbs(workDir) {
			abs, err := filepath.Abs(workDir)
			if err != nil {
				return fmt.Errorf("tool sandbox: resolve working directory: %w", err)
			}
			workDir = abs
		}
		workDir = filepath.Clean(workDir)
		info, statErr := os.Stat(workDir)
		if statErr != nil {
			return fmt.Errorf("tool sandbox: working directory is unavailable: %w", statErr)
		}
		if !info.IsDir() {
			return fmt.Errorf("tool sandbox: working directory is not a directory")
		}
		rel, relErr := filepath.Rel(s.dir, workDir)
		switch {
		case relErr == nil && rel == ".":
			containerWorkdir = "/work"
		case relErr == nil && !strings.HasPrefix(rel, ".."):
			containerWorkdir = path.Join("/work", filepath.ToSlash(rel))
		default:
			if err := validateMountSource(workDir); err != nil {
				return fmt.Errorf("tool sandbox: working directory: %w", err)
			}
			mounts = append(mounts, "-v", workDir+":"+workDir+":ro")
			containerWorkdir = workDir
		}
	}
	for _, d := range s.policy.WritableDirs {
		mounts = append(mounts, "-v", d+":"+d+":rw")
	}

	args := []string{
		"run",
		"--rm",
		"--pull=never",
		"--name", name,
		"--network", "none",
		"--read-only",
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges:true",
		"--pids-limit", strconv.Itoa(s.policy.Container.PidsLimit),
		"--memory", fmt.Sprintf("%dm", s.policy.Container.MemoryMB),
		"--cpus", strconv.FormatFloat(s.policy.Container.CPUs, 'f', -1, 64),
		"--user", s.policy.Container.User,
		"--tmpfs", "/tmp:rw,nosuid,nodev,size=64m",
		"--workdir", containerWorkdir,
	}
	args = append(args, mounts...)
	for _, kv := range containerEnv() {
		args = append(args, "-e", kv)
	}
	program := cmd.Path
	if len(cmd.Args) > 0 && cmd.Args[0] != "" {
		program = cmd.Args[0]
	}
	// Override any image entrypoint so the requested command runs directly;
	// the program is resolved inside the container against its own PATH.
	args = append(args, "--entrypoint", program)
	args = append(args, s.policy.Container.Image)
	if len(cmd.Args) > 1 {
		args = append(args, cmd.Args[1:]...)
	}

	cmd.Path = s.container.path
	cmd.Args = append([]string{s.container.path}, args...)
	cmd.Dir = s.dir
	cmd.Env = s.runtimeCLIEnv()
	preps.Add(1)
	return nil
}

// removeContainers asks the runtime to force-remove every container this
// sandbox prepared. Containers also run with --rm, so a normally exited
// container is already gone; this handles a runtime client that was killed on
// timeout or task cancellation. Failures are ignored because a missing
// container is the expected result after --rm.
func (s *Sandbox) removeContainers(runtime *containerRuntime, names []string) {
	if runtime == nil || len(names) == 0 {
		return
	}
	env := s.runtimeCLIEnv()
	for _, name := range names {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		cmd := exec.CommandContext(ctx, runtime.path, "rm", "-f", name)
		cmd.Env = env
		cmd.Dir = ""
		_ = cmd.Run()
		cancel()
	}
}
