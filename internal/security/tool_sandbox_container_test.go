package security

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"kestrel/internal/toolsandbox"
)

func TestProcessScopeUsesContainerSandboxAndCleansUp(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(t.TempDir(), "runtime.log")
	script := `#!/bin/sh
{
  printf 'CALL'
  for a in "$@"; do printf '\t%s' "$a"; done
  printf '\n'
} >> ` + "'" + strings.ReplaceAll(logPath, "'", `'\''`) + "'" + `
if [ "$1" = "rm" ]; then exit 0; fi
printf 'container-wired\n'
exit 0
`
	if err := os.WriteFile(filepath.Join(dir, "docker"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Cleanup(func() { _ = toolsandbox.Configure(toolsandbox.Policy{}) })
	if err := toolsandbox.Configure(toolsandbox.Policy{
		Mode:      "required",
		Backend:   "container",
		Root:      t.TempDir(),
		Container: toolsandbox.ContainerPolicy{Image: "sandbox:test"},
	}); err != nil {
		t.Fatal(err)
	}
	scope := NewProcessScope()
	ctx := WithProcessScope(context.Background(), scope)
	cmd := exec.Command("sh", "-c", "echo hi")
	var out bytes.Buffer
	cmd.Stdout = &out
	session, err := StartShellSessionContext(ctx, cmd)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	if err := session.Wait(); err != nil {
		t.Fatalf("wait: %v", err)
	}
	if strings.TrimSpace(out.String()) != "container-wired" {
		t.Fatalf("output = %q, want fake container output", out.String())
	}
	if got := scope.SandboxLevel(); got != string(toolsandbox.LevelContainer) {
		t.Fatalf("sandbox level = %q, want container", got)
	}
	sbDir := scope.sandbox.Dir()
	if err := scope.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if _, err := os.Stat(sbDir); !os.IsNotExist(err) {
		t.Fatalf("container sandbox dir survived task cleanup: %v", err)
	}
	logged, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(logged), "CALL\trun") || !strings.Contains(string(logged), "CALL\trm\t-f\tkestrel-sbx-") {
		t.Fatalf("runtime log missing run/cleanup:\n%s", logged)
	}
}
