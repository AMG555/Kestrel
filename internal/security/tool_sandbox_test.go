package security

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"kestrel/internal/toolsandbox"
)

// TestProcessScopeSpawnsToolsInEphemeralSandbox proves the wiring: when the tool
// sandbox is on, a shell started through a run's ProcessScope runs in that run's
// ephemeral directory, its scratch writes land there, and the directory is
// removed with the run. Read-only confinement is left off here so the test does
// not depend on kernel support; the confinement itself is covered by
// internal/toolsandbox against the real kernel.
func TestProcessScopeSpawnsToolsInEphemeralSandbox(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("posix shell")
	}
	readOnly := false
	root := t.TempDir()
	t.Cleanup(func() { _ = toolsandbox.Configure(toolsandbox.Policy{}) })
	if err := toolsandbox.Configure(toolsandbox.Policy{Mode: "auto", Root: root, ReadOnly: &readOnly}); err != nil {
		t.Fatal(err)
	}

	scope := NewProcessScope()
	ctx := WithProcessScope(context.Background(), scope)

	cmd := exec.Command("sh", "-c", "pwd && pwd > marker.txt")
	var out bytes.Buffer
	cmd.Stdout = &out
	session, err := StartShellSessionContext(ctx, cmd)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	if err := session.Wait(); err != nil {
		t.Fatalf("wait: %v", err)
	}

	dir := strings.TrimSpace(out.String())
	if dir == "" {
		t.Fatal("the tool did not report a working directory")
	}
	if dir != scope.sandbox.Dir() {
		t.Fatalf("tool ran in %q, want the ephemeral sandbox %q", dir, scope.sandbox.Dir())
	}
	if !strings.HasPrefix(dir, root) {
		t.Fatalf("the ephemeral sandbox %q is outside the configured root %q", dir, root)
	}
	if _, err := os.Stat(filepath.Join(dir, "marker.txt")); err != nil {
		t.Fatalf("the tool's scratch write did not land in the sandbox: %v", err)
	}
	if got := scope.SandboxLevel(); got != string(toolsandbox.LevelDir) {
		t.Fatalf("sandbox level = %q, want dir", got)
	}

	if err := scope.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("the ephemeral sandbox survived the run: %v", err)
	}
}

// TestProcessScopeRequiredModeRefusesUnmanagedStarts is the fail-closed half:
// in required mode a shell started without a managed task cannot be confined
// and must be refused rather than running directly on the host. With a managed
// scope the same command starts inside the run's sandbox.
func TestProcessScopeRequiredModeRefusesUnmanagedStarts(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("posix shell")
	}
	readOnly := false
	t.Cleanup(func() { _ = toolsandbox.Configure(toolsandbox.Policy{}) })
	if err := toolsandbox.Configure(toolsandbox.Policy{
		Mode:     "required",
		Root:     t.TempDir(),
		ReadOnly: &readOnly,
	}); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command("sh", "-c", "true")
	if _, err := StartShellSessionContext(context.Background(), cmd); !errors.Is(err, ErrSandboxNeedsTask) {
		t.Fatalf("unmanaged start in required mode = %v, want ErrSandboxNeedsTask", err)
	}

	// A managed task whose sandbox handle is missing is refused too.
	broken := &ProcessScope{ID: "broken", sessions: map[*ShellSession]struct{}{}}
	brokenCmd := exec.Command("sh", "-c", "true")
	if _, err := StartShellSessionContext(WithProcessScope(context.Background(), broken), brokenCmd); !errors.Is(err, ErrSandboxInactive) {
		t.Fatalf("start with missing sandbox handle = %v, want ErrSandboxInactive", err)
	}

	scope := NewProcessScope()
	ctx := WithProcessScope(context.Background(), scope)
	managedCmd := exec.Command("sh", "-c", "pwd")
	var out bytes.Buffer
	managedCmd.Stdout = &out
	session, err := StartShellSessionContext(ctx, managedCmd)
	if err != nil {
		t.Fatalf("managed start in required mode: %v", err)
	}
	if err := session.Wait(); err != nil {
		t.Fatalf("wait: %v", err)
	}
	if got := strings.TrimSpace(out.String()); got != scope.sandbox.Dir() {
		t.Fatalf("managed command ran in %q, want sandbox %q", got, scope.sandbox.Dir())
	}
	if err := scope.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
}

// TestProcessScopeSandboxOffChangesNothing is the safety half: with the sandbox
// off (the default) a run's tools are not redirected and no directory is made.
func TestProcessScopeSandboxOffChangesNothing(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("posix shell")
	}
	t.Cleanup(func() { _ = toolsandbox.Configure(toolsandbox.Policy{}) })
	if err := toolsandbox.Configure(toolsandbox.Policy{}); err != nil {
		t.Fatal(err)
	}
	scope := NewProcessScope()
	if got := scope.SandboxLevel(); got != string(toolsandbox.LevelNone) {
		t.Fatalf("level = %q with the sandbox off, want none", got)
	}
	if scope.sandbox.Dir() != "" {
		t.Fatalf("the sandbox created %q with the sandbox off", scope.sandbox.Dir())
	}

	cmd := exec.Command("sh", "-c", "true")
	if err := scope.sandbox.Prepare(cmd); err != nil {
		t.Fatal(err)
	}
	if cmd.Dir != "" {
		t.Fatalf("an off sandbox set a working directory: %q", cmd.Dir)
	}
	if cmd.Env != nil {
		t.Fatalf("an off sandbox set an environment: %v", cmd.Env)
	}
	if err := scope.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
}
