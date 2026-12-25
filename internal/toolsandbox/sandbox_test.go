package toolsandbox

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func boolPtr(b bool) *bool { return &b }

func TestNormalizeRejectsUnknownMode(t *testing.T) {
	if _, err := normalize(Policy{Mode: "strict"}); err == nil {
		t.Fatal("an unknown mode was accepted; a typo would leave the sandbox silently off")
	}
}

func TestNormalizeDefaultsOffAndRoot(t *testing.T) {
	p, err := normalize(Policy{})
	if err != nil {
		t.Fatal(err)
	}
	if p.Mode != string(ModeOff) {
		t.Fatalf("empty mode = %q, want off", p.Mode)
	}
	if p.Root != "" {
		t.Fatalf("an off sandbox must not materialize a root; got %q", p.Root)
	}
	p, err = normalize(Policy{Mode: "auto"})
	if err != nil {
		t.Fatal(err)
	}
	if p.Root == "" {
		t.Fatal("an enabled sandbox must default its root")
	}
	if !strings.Contains(p.Root, "kestrel-tool-sandbox") {
		t.Fatalf("unexpected default root %q", p.Root)
	}
}

func TestNormalizeRequiresBothUIDAndGID(t *testing.T) {
	if _, err := normalize(Policy{Mode: "auto", UID: 65534}); err == nil {
		t.Fatal("a uid without a gid was accepted")
	}
	if _, err := normalize(Policy{Mode: "auto", GID: 65534}); err == nil {
		t.Fatal("a gid without a uid was accepted")
	}
	if _, err := normalize(Policy{Mode: "auto", UID: -1, GID: -1}); err == nil {
		t.Fatal("a negative uid/gid was accepted")
	}
	if _, err := normalize(Policy{Mode: "auto", UID: 65534, GID: 65534}); err != nil {
		t.Fatalf("a paired uid/gid was rejected: %v", err)
	}
}

func TestCleanDirsDedupesAndAbsolutizes(t *testing.T) {
	got := cleanDirs([]string{" /tmp ", "", "/tmp", "/var"})
	if len(got) != 2 {
		t.Fatalf("cleanDirs = %v, want two entries", got)
	}
	for _, d := range got {
		if !filepath.IsAbs(d) {
			t.Fatalf("cleanDirs left a relative path: %q", d)
		}
	}
}

func TestSanitizeProducesOnePathElement(t *testing.T) {
	got := sanitize("../../etc/passwd")
	if strings.ContainsAny(got, "/\\") {
		t.Fatalf("sanitize left a path separator: %q", got)
	}
	if got := sanitize(""); got != "run" {
		t.Fatalf("empty id = %q, want run", got)
	}
	if got := sanitize("a b:c"); strings.ContainsAny(got, " :") {
		t.Fatalf("sanitize left unsafe characters: %q", got)
	}
}

func TestNewOffIsInert(t *testing.T) {
	sb, err := newWithPolicy(Policy{}, "run-1")
	if err != nil {
		t.Fatal(err)
	}
	if sb.Level() != LevelNone {
		t.Fatalf("level = %q, want none", sb.Level())
	}
	if sb.Dir() != "" {
		t.Fatalf("an off sandbox has a directory %q", sb.Dir())
	}
	cmd := exec.Command("/bin/true")
	before := cmd.Path
	if err := sb.Prepare(cmd); err != nil {
		t.Fatal(err)
	}
	if cmd.Path != before || cmd.Dir != "" || cmd.Env != nil {
		t.Fatal("an off sandbox changed the command")
	}
	if err := sb.Close(); err != nil {
		t.Fatalf("Close on an off sandbox: %v", err)
	}
}

func TestNewAutoCreatesAndRemovesEphemeralDir(t *testing.T) {
	root := t.TempDir()
	sb, err := newWithPolicy(Policy{Mode: "auto", Root: root, ReadOnly: boolPtr(false)}, "run-1")
	if err != nil {
		t.Fatal(err)
	}
	dir := sb.Dir()
	if dir == "" {
		t.Fatal("no ephemeral directory was created")
	}
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		t.Fatalf("ephemeral directory missing: %v", err)
	}
	if !strings.HasPrefix(dir, root) {
		t.Fatalf("ephemeral directory %q is outside the configured root %q", dir, root)
	}
	if err := sb.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("Close left the ephemeral directory: %v", err)
	}
	// Close is idempotent.
	if err := sb.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestPrepareSetsCwdAndTmpdir(t *testing.T) {
	sb, err := newWithPolicy(Policy{Mode: "auto", Root: t.TempDir(), ReadOnly: boolPtr(false)}, "run-1")
	if err != nil {
		t.Fatal(err)
	}
	defer sb.Close()

	cmd := exec.Command("/bin/true")
	if err := sb.Prepare(cmd); err != nil {
		t.Fatal(err)
	}
	if cmd.Dir != sb.Dir() {
		t.Fatalf("cwd = %q, want the sandbox dir %q", cmd.Dir, sb.Dir())
	}
	if !envHas(cmd.Env, "TMPDIR="+sb.Dir()) {
		t.Fatalf("TMPDIR was not pointed at the sandbox: %v", cmd.Env)
	}

	// A caller that already chose a working directory keeps it.
	other := exec.Command("/bin/true")
	other.Dir = "/etc"
	if err := sb.Prepare(other); err != nil {
		t.Fatal(err)
	}
	if other.Dir != "/etc" {
		t.Fatalf("an explicit cwd was overwritten: %q", other.Dir)
	}
}

func TestPrepareWrapsWhenConfinementIsAvailable(t *testing.T) {
	if !Supported() {
		t.Skip("this host cannot confine a process; nothing to wrap")
	}
	sb, err := newWithPolicy(Policy{Mode: "auto", Root: t.TempDir(), ReadOnly: boolPtr(true)}, "run-1")
	if err != nil {
		t.Fatal(err)
	}
	defer sb.Close()
	if sb.Level() != LevelReadOnly && sb.Level() != LevelFull {
		t.Fatalf("level = %q, want a confined level", sb.Level())
	}
	cmd := exec.Command("/bin/true")
	origPath := cmd.Path
	if err := sb.Prepare(cmd); err != nil {
		t.Fatal(err)
	}
	if cmd.Path == origPath {
		t.Fatal("the command was not routed through the sandbox helper")
	}
	if !containsArg(cmd.Args, HelperCommand) {
		t.Fatalf("helper command missing from args: %v", cmd.Args)
	}
	if !containsArg(cmd.Args, origPath) {
		t.Fatalf("the original program was not preserved for the helper: %v", cmd.Args)
	}
}

func TestSpecRoundTrip(t *testing.T) {
	in := spec{ReadOnly: []string{"/"}, Writable: []string{"/tmp/x"}, Devices: []string{"/dev/null"}, EnforceFS: true, DenyNetwork: true}
	enc, err := encodeSpec(in)
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(enc, " /") {
		t.Fatalf("encoded spec %q is not argv-safe", enc)
	}
	out, err := decodeSpec(enc)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(out.ReadOnly, ",") != "/" || strings.Join(out.Writable, ",") != "/tmp/x" || !out.EnforceFS || !out.DenyNetwork {
		t.Fatalf("round trip changed the spec: %+v", out)
	}
}

func TestConfigureRecordsPolicy(t *testing.T) {
	t.Cleanup(func() { _ = Configure(Policy{}) })
	if err := Configure(Policy{Mode: "auto", Root: t.TempDir()}); err != nil {
		t.Fatal(err)
	}
	if got := Configured(); got.Mode != string(ModeAuto) {
		t.Fatalf("configured mode = %q, want auto", got.Mode)
	}
	if err := Configure(Policy{Mode: "bogus"}); err == nil {
		t.Fatal("Configure accepted an unknown mode")
	}
}

func TestRequiredReflectsConfiguredMode(t *testing.T) {
	t.Cleanup(func() { _ = Configure(Policy{}) })
	if err := Configure(Policy{}); err != nil {
		t.Fatal(err)
	}
	if Required() {
		t.Fatal("required reported true with the sandbox off")
	}
	if err := Configure(Policy{Mode: "auto", Root: t.TempDir()}); err != nil {
		t.Fatal(err)
	}
	if Required() {
		t.Fatal("required reported true in auto mode")
	}
	if err := Configure(Policy{Mode: "required", Root: t.TempDir(), ReadOnly: boolPtr(false)}); err != nil {
		t.Fatal(err)
	}
	if !Required() {
		t.Fatal("required reported false in required mode")
	}
}

func envHas(env []string, want string) bool {
	for _, e := range env {
		if e == want {
			return true
		}
	}
	return false
}

func containsArg(args []string, want string) bool {
	for _, a := range args {
		if a == want {
			return true
		}
	}
	return false
}
