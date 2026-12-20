package app

import (
	"io"
	"os"
	"strings"
	"testing"

	"kestrel/internal/demoguard"
)

// captureStdout runs fn while capturing what it writes to os.Stdout.
func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	os.Stdout = w
	defer func() { os.Stdout = old }()

	fn()
	if err := w.Close(); err != nil {
		t.Fatalf("close pipe writer: %v", err)
	}
	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("read captured stdout: %v", err)
	}
	_ = r.Close()
	return string(out)
}

func TestPrintBootstrapAdminPasswordSuppressedInDemoMode(t *testing.T) {
	demoguard.SetGlobal(demoguard.New(demoguard.Config{Enabled: true, Channel: "demo"}))
	t.Cleanup(func() { demoguard.SetGlobal(nil) })

	out := captureStdout(t, func() {
		printBootstrapAdminPassword("random-bootstrap-password")
	})
	if strings.TrimSpace(out) != "" {
		t.Fatalf("demo mode printed bootstrap credentials: %q", out)
	}
}

func TestPrintBootstrapAdminPasswordShownForNormalStart(t *testing.T) {
	demoguard.SetGlobal(nil)

	out := captureStdout(t, func() {
		printBootstrapAdminPassword("random-bootstrap-password")
	})
	if !strings.Contains(out, "ADMIN SETUP REQUIRED") || !strings.Contains(out, "random-bootstrap-password") {
		t.Fatalf("normal start did not print bootstrap credentials: %q", out)
	}
}

func TestPrintBootstrapAdminPasswordIgnoresEmptyPassword(t *testing.T) {
	demoguard.SetGlobal(nil)

	out := captureStdout(t, func() {
		printBootstrapAdminPassword("")
	})
	if strings.TrimSpace(out) != "" {
		t.Fatalf("empty password printed output: %q", out)
	}
}
