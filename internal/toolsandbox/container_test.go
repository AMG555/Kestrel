package toolsandbox

import (
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func writeFakeRuntime(t *testing.T, dir, name, logPath string) string {
	t.Helper()
	script := `#!/bin/sh
log=` + shellQuote(logPath) + `
{
  printf 'CALL'
  for a in "$@"; do
    printf '\t%s' "$a"
  done
  printf '\n'
  printf 'SECRET=%s\n' "${KESTREL_TEST_SECRET:-}"
  printf 'DOCKER_HOST=%s\n' "${DOCKER_HOST:-}"
} >> "$log"
if [ "$1" = "rm" ]; then
  exit 0
fi
printf 'fake-runtime-output\n'
exit 0
`
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func setPath(t *testing.T, dirs ...string) {
	t.Helper()
	t.Setenv("PATH", strings.Join(dirs, string(os.PathListSeparator)))
}

func TestNormalizeContainerPolicyDefaultsAndValidation(t *testing.T) {
	p, err := normalize(Policy{
		Mode:    "auto",
		Backend: "container",
		Root:    t.TempDir(),
		Container: ContainerPolicy{
			Image: "  sandbox:test  ",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if p.Backend != "container" || p.Container.Image != "sandbox:test" {
		t.Fatalf("backend/image = %q %q", p.Backend, p.Container.Image)
	}
	if p.Container.Runtime != "auto" || p.Container.MemoryMB != 512 || p.Container.CPUs != 1 || p.Container.PidsLimit != 256 || p.Container.User != "65534:65534" {
		t.Fatalf("container defaults = %+v", p.Container)
	}
	if !filepath.IsAbs(p.Root) {
		t.Fatalf("container root was not made absolute: %q", p.Root)
	}

	// Backend defaults to process and container fields are ignored there.
	proc, err := normalize(Policy{Mode: "auto"})
	if err != nil {
		t.Fatal(err)
	}
	if proc.Backend != "process" {
		t.Fatalf("default backend = %q, want process", proc.Backend)
	}

	bad := []Policy{
		{Mode: "auto", Backend: "vm"},
		{Mode: "auto", Backend: "container"},
		{Mode: "auto", Backend: "container", Container: ContainerPolicy{Image: "--privileged"}},
		{Mode: "auto", Backend: "container", Container: ContainerPolicy{Image: "img;rm"}},
		{Mode: "auto", Backend: "container", Container: ContainerPolicy{Image: "img", Runtime: "lxc"}},
		{Mode: "auto", Backend: "container", Container: ContainerPolicy{Image: "img", MemoryMB: 1}},
		{Mode: "auto", Backend: "container", Container: ContainerPolicy{Image: "img", CPUs: -1}},
		{Mode: "auto", Backend: "container", Container: ContainerPolicy{Image: "img", CPUs: math.NaN()}},
		{Mode: "auto", Backend: "container", Container: ContainerPolicy{Image: "img", CPUs: math.Inf(1)}},
		{Mode: "auto", Backend: "container", Container: ContainerPolicy{Image: "img", PidsLimit: -1}},
		{Mode: "auto", Backend: "container", Container: ContainerPolicy{Image: "img", User: "root"}},
		{Mode: "auto", Backend: "container", Container: ContainerPolicy{Image: "img", User: "1:2:3"}},
		{Mode: "auto", Backend: "container", Container: ContainerPolicy{Image: "img"}, Root: "/tmp/a:b"},
		{Mode: "auto", Backend: "container", Container: ContainerPolicy{Image: "img"}, Root: t.TempDir(), WritableDirs: []string{"/tmp/a:b"}},
	}
	for i, policy := range bad {
		if policy.Root == "" && policy.Backend == "container" && policy.Container.Image == "img" && policy.Container.Runtime == "" && policy.Container.MemoryMB == 0 && policy.Container.CPUs == 0 && policy.Container.PidsLimit == 0 && policy.Container.User == "" {
			policy.Root = t.TempDir()
		}
		if _, err := normalize(policy); err == nil {
			t.Errorf("case %d: invalid container policy accepted: %+v", i, policy)
		}
	}
}

func TestResolveContainerRuntimePrefersDockerThenPodman(t *testing.T) {
	dir := t.TempDir()
	writeFakeRuntime(t, dir, "docker", filepath.Join(dir, "log"))
	writeFakeRuntime(t, dir, "podman", filepath.Join(dir, "log"))
	setPath(t, dir)
	name, path, err := ResolveContainerRuntime("auto")
	if err != nil || name != "docker" || path != filepath.Join(dir, "docker") {
		t.Fatalf("auto resolve = %q %q %v", name, path, err)
	}
	name, path, err = ResolveContainerRuntime("podman")
	if err != nil || name != "podman" || path != filepath.Join(dir, "podman") {
		t.Fatalf("podman resolve = %q %q %v", name, path, err)
	}
	if _, _, err := ResolveContainerRuntime("lxc"); err == nil {
		t.Fatal("invalid runtime accepted")
	}

	onlyPodman := t.TempDir()
	writeFakeRuntime(t, onlyPodman, "podman", filepath.Join(onlyPodman, "log"))
	setPath(t, onlyPodman)
	name, _, err = ResolveContainerRuntime("auto")
	if err != nil || name != "podman" {
		t.Fatalf("podman-only auto resolve = %q %v", name, err)
	}

	setPath(t, t.TempDir())
	if _, _, err := ResolveContainerRuntime("auto"); err == nil {
		t.Fatal("missing runtime resolved")
	}
}

func TestConfigureContainerRequiredFailsClosedAndAutoFallsBack(t *testing.T) {
	t.Cleanup(func() { _ = Configure(Policy{}) })
	readOnly := false
	base := Policy{
		Mode:     "required",
		Backend:  "container",
		Root:     t.TempDir(),
		ReadOnly: &readOnly,
		Container: ContainerPolicy{
			Image: "sandbox:test",
		},
	}

	setPath(t, t.TempDir())
	if err := Configure(base); err == nil || !strings.Contains(err.Error(), "runtime") {
		t.Fatalf("required container without runtime = %v, want fail-closed", err)
	}

	// Auto degrades to the host-process backend and says so through its level.
	autoPolicy := base
	autoPolicy.Mode = "auto"
	if err := Configure(autoPolicy); err != nil {
		t.Fatalf("auto container without runtime refused: %v", err)
	}
	sb, err := New("fallback")
	if err != nil {
		t.Fatal(err)
	}
	if sb.Level() != LevelDir {
		t.Fatalf("fallback level = %q, want dir", sb.Level())
	}
	if err := sb.Close(); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	logPath := filepath.Join(dir, "log")
	writeFakeRuntime(t, dir, "docker", logPath)
	setPath(t, dir)
	t.Setenv("KESTREL_TEST_SECRET", "probe-must-not-leak")
	// The container backend does not require host Landlock or uid/gid privilege.
	remap := base
	remap.UID = 65534
	remap.GID = 65534
	if err := Configure(remap); err != nil {
		t.Fatalf("required container with runtime and local image refused: %v", err)
	}
	logged, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	logText := string(logged)
	if !strings.Contains(logText, "CALL\timage\tinspect\tsandbox:test") {
		t.Fatalf("required container configure did not probe the local image:\n%s", logText)
	}
	if strings.Contains(logText, "probe-must-not-leak") {
		t.Fatalf("image probe inherited a host secret:\n%s", logText)
	}
	sb, err = New("container-run")
	if err != nil {
		t.Fatal(err)
	}
	if sb.Level() != LevelContainer {
		t.Fatalf("level = %q, want container", sb.Level())
	}
	if info, err := os.Stat(sb.Dir()); err != nil || info.Mode().Perm() != 0o777 {
		t.Fatalf("container workdir mode = %v err=%v, want 0777 ephemeral dir", info, err)
	}
	if got := sb.Describe(); !strings.Contains(got, "container via docker") || !strings.Contains(got, "sandbox:test") || !strings.Contains(got, "network none") {
		t.Fatalf("describe = %q", got)
	}
	if err := sb.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestConfigureContainerRequiredVerifiesLocalImageAndDaemon(t *testing.T) {
	t.Cleanup(func() { _ = Configure(Policy{}) })
	dir := t.TempDir()
	logPath := filepath.Join(dir, "log")
	script := `#!/bin/sh
log=` + shellQuote(logPath) + `
{
  printf 'CALL'
  for a in "$@"; do printf '\t%s' "$a"; done
  printf '\n'
  printf 'SECRET=%s\n' "${KESTREL_TEST_SECRET:-}"
} >> "$log"
if [ "$1" = "image" ] && [ "$2" = "inspect" ]; then
  echo 'Error response from daemon: No such image: sandbox:missing' >&2
  exit 1
fi
exit 0
`
	if err := os.WriteFile(filepath.Join(dir, "docker"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	setPath(t, dir)
	t.Setenv("KESTREL_TEST_SECRET", "probe-must-not-leak")
	policy := Policy{
		Mode:    "required",
		Backend: "container",
		Root:    t.TempDir(),
		Container: ContainerPolicy{
			Image: "sandbox:missing",
		},
	}
	err := Configure(policy)
	if err == nil {
		t.Fatal("required container with a missing/unverifiable image was accepted")
	}
	for _, want := range []string{"runtime docker", "image", "sandbox:missing", "daemon unreachable or image missing"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("missing-image error %q lacks %q", err, want)
		}
	}
	logged, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	logText := string(logged)
	if !strings.Contains(logText, "CALL\timage\tinspect\tsandbox:missing") {
		t.Fatalf("runtime was not asked to inspect the image:\n%s", logText)
	}
	if strings.Contains(logText, "probe-must-not-leak") {
		t.Fatalf("image probe inherited a host secret:\n%s", logText)
	}

	// Auto mode starts even when the daemon/image probe fails; the doctor check
	// reports the warning instead of refusing start-up.
	auto := policy
	auto.Mode = "auto"
	if err := Configure(auto); err != nil {
		t.Fatalf("auto container start-up was refused by image probe: %v", err)
	}
	if _, err := ProbeContainerRuntime(auto); err == nil {
		t.Fatal("ProbeContainerRuntime accepted a missing image")
	}

	// An unreachable daemon (non-zero exit with no output) is also fail-closed
	// in required mode.
	deadDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(deadDir, "docker"), []byte("#!/bin/sh\necho 'Cannot connect to the Docker daemon' >&2\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	setPath(t, deadDir)
	policy.Container.Image = "sandbox:test"
	if err := Configure(policy); err == nil || !strings.Contains(err.Error(), "daemon unreachable") {
		t.Fatalf("required container with an unreachable daemon = %v, want fail-closed", err)
	}
}

func TestContainerPrepareFlagsEnvAndCleanup(t *testing.T) {
	root := t.TempDir()
	runtimeDir := t.TempDir()
	logPath := filepath.Join(t.TempDir(), "runtime.log")
	dockerPath := writeFakeRuntime(t, runtimeDir, "docker", logPath)
	hostPath := os.Getenv("PATH")
	setPath(t, runtimeDir, hostPath)
	t.Setenv("KESTREL_TEST_SECRET", "host-secret-value")
	t.Setenv("LANG", "C.UTF-8")
	t.Setenv("DOCKER_HOST", "unix:///tmp/fake-docker.sock")
	outDir := t.TempDir()
	sb, err := newWithPolicy(Policy{
		Mode:         "auto",
		Backend:      "container",
		Root:         root,
		WritableDirs: []string{outDir},
		Container: ContainerPolicy{
			Runtime:   "docker",
			Image:     "sandbox:test",
			MemoryMB:  128,
			CPUs:      0.5,
			PidsLimit: 32,
			User:      "1234:1234",
		},
	}, "runid")
	if err != nil {
		t.Fatal(err)
	}
	if sb.Level() != LevelContainer {
		t.Fatalf("level = %q", sb.Level())
	}

	cmd := exec.Command("sh", "-c", "echo hi")
	cmd.Env = []string{"KESTREL_TEST_SECRET=cmd-secret", "FOO=bar"}
	if err := sb.Prepare(cmd); err != nil {
		t.Fatal(err)
	}
	if cmd.Path != dockerPath {
		t.Fatalf("cmd.Path = %q, want fake runtime %q", cmd.Path, dockerPath)
	}
	if cmd.Dir != sb.Dir() {
		t.Fatalf("runtime cwd = %q, want sandbox dir %q", cmd.Dir, sb.Dir())
	}
	args := cmd.Args
	if len(args) < 3 || args[0] != dockerPath || args[1] != "run" {
		t.Fatalf("unexpected runtime args: %v", args)
	}
	hasArg := func(want string) bool {
		for _, a := range args {
			if a == want {
				return true
			}
		}
		return false
	}
	valueAfter := func(flag string) []string {
		var out []string
		for i := 0; i+1 < len(args); i++ {
			if args[i] == flag {
				out = append(out, args[i+1])
			}
		}
		return out
	}
	for _, want := range []string{"--rm", "--pull=never", "run", "sandbox:test"} {
		if !hasArg(want) {
			t.Errorf("missing %q in args %v", want, args)
		}
	}
	if got := valueAfter("--network"); len(got) != 1 || got[0] != "none" {
		t.Errorf("--network = %v, want none", got)
	}
	if got := valueAfter("--cap-drop"); len(got) != 1 || got[0] != "ALL" {
		t.Errorf("--cap-drop = %v, want ALL", got)
	}
	if got := valueAfter("--security-opt"); len(got) != 1 || got[0] != "no-new-privileges:true" {
		t.Errorf("--security-opt = %v", got)
	}
	if got := valueAfter("--pids-limit"); len(got) != 1 || got[0] != "32" {
		t.Errorf("--pids-limit = %v", got)
	}
	if got := valueAfter("--memory"); len(got) != 1 || got[0] != "128m" {
		t.Errorf("--memory = %v", got)
	}
	if got := valueAfter("--cpus"); len(got) != 1 || got[0] != "0.5" {
		t.Errorf("--cpus = %v", got)
	}
	if got := valueAfter("--user"); len(got) != 1 || got[0] != "1234:1234" {
		t.Errorf("--user = %v", got)
	}
	if got := valueAfter("--workdir"); len(got) != 1 || got[0] != "/work" {
		t.Errorf("--workdir = %v", got)
	}
	if got := valueAfter("--tmpfs"); len(got) != 1 || got[0] != "/tmp:rw,nosuid,nodev,size=64m" {
		t.Errorf("--tmpfs = %v", got)
	}
	if got := valueAfter("-v"); len(got) != 2 || got[0] != sb.Dir()+":/work:rw" || got[1] != outDir+":"+outDir+":rw" {
		t.Errorf("-v mounts = %v", got)
	}
	envs := valueAfter("-e")
	envJoined := strings.Join(envs, "\n")
	if !strings.Contains(envJoined, "LANG=C.UTF-8") || !strings.Contains(envJoined, "TMPDIR=/tmp") || !strings.Contains(envJoined, "HOME=/tmp") {
		t.Errorf("container env = %v", envs)
	}
	if strings.Contains(envJoined, "KESTREL_TEST_SECRET") || strings.Contains(envJoined, "FOO=bar") {
		t.Fatalf("host/caller secret env was forwarded to the container: %v", envs)
	}
	if strings.Join(args, " ") == "" || strings.Contains(strings.Join(args, " "), "host-secret-value") || strings.Contains(strings.Join(args, " "), "cmd-secret") {
		t.Fatalf("secret leaked into runtime args: %v", args)
	}
	// Runtime CLI environment is scrubbed too.
	if strings.Contains(strings.Join(cmd.Env, "\n"), "KESTREL_TEST_SECRET") || strings.Contains(strings.Join(cmd.Env, "\n"), "host-secret-value") {
		t.Fatalf("secret leaked into runtime CLI env: %v", cmd.Env)
	}
	if !envHas(cmd.Env, "DOCKER_HOST=unix:///tmp/fake-docker.sock") || !envHas(cmd.Env, "TMPDIR="+sb.Dir()) {
		t.Fatalf("runtime CLI env missing socket/tmp vars: %v", cmd.Env)
	}
	if !containsPair(args, "--entrypoint", "sh") {
		t.Fatalf("--entrypoint = %v, want sh", args)
	}
	// The original command arguments follow the image; the program itself is
	// the entrypoint override.
	imageIdx := -1
	for i, a := range args {
		if a == "sandbox:test" {
			imageIdx = i
			break
		}
	}
	if imageIdx < 0 || imageIdx+2 >= len(args) || args[imageIdx+1] != "-c" || args[imageIdx+2] != "echo hi" {
		t.Fatalf("command after image = %v", args)
	}
	name := valueAfter("--name")[0]
	if !strings.HasPrefix(name, "kestrel-sbx-runid-") {
		t.Fatalf("container name = %q", name)
	}

	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("fake runtime execution failed: %v\n%s", err, out)
	}
	if strings.TrimSpace(string(out)) != "fake-runtime-output" {
		t.Fatalf("fake runtime output = %q", out)
	}
	logged, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	logText := string(logged)
	if !strings.Contains(logText, "CALL\trun\t--rm\t--pull=never") || !strings.Contains(logText, "--network\tnone") {
		t.Fatalf("fake runtime did not receive expected args:\n%s", logText)
	}
	if strings.Contains(logText, "host-secret-value") || strings.Contains(logText, "cmd-secret") {
		t.Fatalf("runtime CLI saw a secret env:\n%s", logText)
	}
	if !strings.Contains(logText, "SECRET=\n") {
		t.Fatalf("runtime CLI inherited secret env:\n%s", logText)
	}

	dir := sb.Dir()
	if err := sb.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("container ephemeral dir survived Close: %v", err)
	}
	logged, err = os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(logged), "CALL\trm\t-f\t"+name) {
		t.Fatalf("Close did not force-remove container %q:\n%s", name, logged)
	}
}

func TestContainerPrepareWorkdirMapping(t *testing.T) {
	runtimeDir := t.TempDir()
	logPath := filepath.Join(t.TempDir(), "runtime.log")
	writeFakeRuntime(t, runtimeDir, "docker", logPath)
	setPath(t, runtimeDir, os.Getenv("PATH"))
	root := t.TempDir()
	sb, err := newWithPolicy(Policy{
		Mode:      "auto",
		Backend:   "container",
		Root:      root,
		Container: ContainerPolicy{Image: "sandbox:test"},
	}, "wd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sb.Close() })

	sub := filepath.Join(sb.Dir(), "sub")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "-c", "true")
	cmd.Dir = sub
	if err := sb.Prepare(cmd); err != nil {
		t.Fatal(err)
	}
	if !containsPair(cmd.Args, "--workdir", "/work/sub") {
		t.Fatalf("inside-sandbox workdir not mapped: %v", cmd.Args)
	}
	if containsPair(cmd.Args, "-v", sub+":"+sub+":ro") {
		t.Fatalf("inside-sandbox workdir was mounted separately: %v", cmd.Args)
	}

	outside := t.TempDir()
	cmd2 := exec.Command("sh", "-c", "true")
	cmd2.Dir = outside
	if err := sb.Prepare(cmd2); err != nil {
		t.Fatal(err)
	}
	if !containsPair(cmd2.Args, "--workdir", outside) || !containsPair(cmd2.Args, "-v", outside+":"+outside+":ro") {
		t.Fatalf("outside workdir not mounted read-only: %v", cmd2.Args)
	}

	bad := exec.Command("sh", "-c", "true")
	bad.Dir = filepath.Join(sb.Dir(), "does-not-exist")
	if err := sb.Prepare(bad); err == nil {
		t.Fatal("missing working directory accepted")
	}
}

func containsPair(args []string, first, second string) bool {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == first && args[i+1] == second {
			return true
		}
	}
	return false
}

func TestContainerSandboxRealRuntime(t *testing.T) {
	if testing.Short() {
		t.Skip("short mode")
	}
	image := strings.TrimSpace(os.Getenv("KESTREL_TEST_CONTAINER_IMAGE"))
	if image == "" {
		t.Skip("set KESTREL_TEST_CONTAINER_IMAGE to a local shell-capable image to run the real container test")
	}
	if _, _, err := ResolveContainerRuntime("auto"); err != nil {
		t.Skipf("no container runtime available: %v", err)
	}
	t.Setenv("KESTREL_TEST_SECRET", "must-not-enter-container")
	sb, err := newWithPolicy(Policy{
		Mode:    "required",
		Backend: "container",
		Root:    t.TempDir(),
		Container: ContainerPolicy{
			Image:     image,
			MemoryMB:  256,
			CPUs:      1,
			PidsLimit: 64,
		},
	}, "real")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sb.Close() }()
	if sb.Level() != LevelContainer {
		t.Fatalf("level = %q, want container", sb.Level())
	}
	script := `set -e
echo ok > marker.txt
test "$(cat marker.txt)" = ok
if touch /etc/kestrel-read-only-test 2>/dev/null; then exit 8; fi
test -z "${KESTREL_TEST_SECRET:-}"
for i in /sys/class/net/*; do
  n=${i##*/}
  test "$n" = lo || exit 9
done
echo container-ok`
	cmd := exec.Command("sh", "-c", script)
	cmd.Env = []string{"KESTREL_TEST_SECRET=cmd-secret"}
	if err := sb.Prepare(cmd); err != nil {
		t.Fatal(err)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("real container command failed: %v\n%s", err, out)
	}
	if strings.TrimSpace(string(out)) != "container-ok" {
		t.Fatalf("container output = %q", out)
	}
	if data, err := os.ReadFile(filepath.Join(sb.Dir(), "marker.txt")); err != nil || strings.TrimSpace(string(data)) != "ok" {
		t.Fatalf("marker in bind-mounted /work = %q err=%v", data, err)
	}
}
