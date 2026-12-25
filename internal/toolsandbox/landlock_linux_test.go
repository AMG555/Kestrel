//go:build linux

package toolsandbox

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestLandlockEnforcesReadOnly proves, against the real kernel, that the
// confinement does what it claims: a tool may write inside the directory it was
// given and nowhere else. It runs the actual restriction in a child process,
// because a Landlock restriction cannot be undone once applied.
func TestLandlockEnforcesReadOnly(t *testing.T) {
	if !landlockSupported() {
		t.Skip("landlock is unavailable on this host")
	}
	allow := t.TempDir()
	deny := t.TempDir()
	enc, err := encodeSpec(spec{
		ReadOnly:  []string{"/"},
		Writable:  []string{allow},
		Devices:   []string{"/dev/null"},
		EnforceFS: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestLandlockHelperProcess$")
	cmd.Env = append(os.Environ(),
		"TOOLSANDBOX_HELPER=1",
		"TOOLSANDBOX_SPEC="+enc,
		"TOOLSANDBOX_ALLOW="+allow,
		"TOOLSANDBOX_DENY="+deny,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("helper process failed: %v\n%s", err, out)
	}
	got := string(out)
	if !strings.Contains(got, "ALLOW=ok") {
		t.Fatalf("a write inside the sandbox was refused:\n%s", got)
	}
	if !strings.Contains(got, "DENY=denied") {
		t.Fatalf("a write outside the sandbox was allowed:\n%s", got)
	}
	if !strings.Contains(got, "DEVNULL=ok") {
		t.Fatalf("a write to /dev/null was refused (an ordinary redirection broke):\n%s", got)
	}
}

// TestLandlockHelperProcess is the body of the confined child. It is only a test
// when the marker is set, so a normal `go test` run skips straight past it.
func TestLandlockHelperProcess(t *testing.T) {
	if os.Getenv("TOOLSANDBOX_HELPER") != "1" {
		return
	}
	sp, err := decodeSpec(os.Getenv("TOOLSANDBOX_SPEC"))
	if err != nil {
		fmt.Println("APPLY_ERR decode:", err)
		os.Exit(3)
	}
	if err := applySandbox(sp); err != nil {
		fmt.Println("APPLY_ERR:", err)
		os.Exit(3)
	}
	allow := os.Getenv("TOOLSANDBOX_ALLOW")
	deny := os.Getenv("TOOLSANDBOX_DENY")
	fmt.Printf("ALLOW=%s\n", statusOf(os.WriteFile(filepath.Join(allow, "f"), []byte("x"), 0o600)))
	fmt.Printf("DENY=%s\n", verdictOf(os.WriteFile(filepath.Join(deny, "f"), []byte("x"), 0o600)))
	fmt.Printf("DEVNULL=%s\n", statusOf(writeDevNull()))
	os.Exit(0)
}

func writeDevNull() error {
	f, err := os.OpenFile("/dev/null", os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write([]byte("x"))
	return err
}

func statusOf(err error) string {
	if err == nil {
		return "ok"
	}
	return "err:" + err.Error()
}

func verdictOf(err error) string {
	if err == nil {
		return "allowed"
	}
	if os.IsPermission(err) {
		return "denied"
	}
	return "err:" + err.Error()
}
