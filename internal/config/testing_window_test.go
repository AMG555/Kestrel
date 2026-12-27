package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeTestingWindowConfig(t *testing.T, securityBlock string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	body := "security:\n" + securityBlock
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestExampleConfigShipsTestingWindowDisabled(t *testing.T) {
	cfg, err := Load(filepath.Join("..", "..", "config.example.yaml"))
	if err != nil {
		t.Fatalf("load example: %v", err)
	}
	if cfg.Security.TestingWindow.Enabled {
		t.Fatal("config.example.yaml must ship testing_window disabled")
	}
	if len(cfg.Security.TestingWindow.AuthorizedWindows) != 0 || len(cfg.Security.TestingWindow.BlackoutWindows) != 0 {
		t.Fatalf("config.example.yaml must not ship active testing windows: %+v", cfg.Security.TestingWindow)
	}
}

func TestLoadTestingWindowValid(t *testing.T) {
	path := writeTestingWindowConfig(t, `  testing_window:
    enabled: true
    authorized_windows:
      - start: "2026-01-01T09:00:00+02:00"
        end: "2026-01-01T17:00:00+02:00"
        label: "engagement-42"
    blackout_windows:
      - start: "2026-01-01T12:00:00Z"
        end: "2026-01-01T13:00:00Z"
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load valid testing window: %v", err)
	}
	if !cfg.Security.TestingWindow.Enabled {
		t.Fatal("testing window should be enabled")
	}
	if got := len(cfg.Security.TestingWindow.AuthorizedWindows); got != 1 {
		t.Fatalf("authorized windows = %d", got)
	}
	if got := cfg.Security.TestingWindow.AuthorizedWindows[0].Label; got != "engagement-42" {
		t.Fatalf("label = %q", got)
	}
}

func TestLoadTestingWindowRejectsNaiveTimestampEvenWhenDisabled(t *testing.T) {
	path := writeTestingWindowConfig(t, `  testing_window:
    enabled: false
    authorized_windows:
      - start: "2026-01-01T09:00:00"
        end: "2026-01-01T17:00:00Z"
`)
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected load error for timezone-naive timestamp")
	}
	if !strings.Contains(err.Error(), "testing window config is invalid") || !strings.Contains(err.Error(), "authorized_windows[0].start") {
		t.Fatalf("error should identify the invalid field: %v", err)
	}
}

func TestLoadTestingWindowRejectsMalformedBlackout(t *testing.T) {
	path := writeTestingWindowConfig(t, `  testing_window:
    enabled: true
    authorized_windows:
      - start: "2026-01-01T09:00:00Z"
        end: "2026-01-01T17:00:00Z"
    blackout_windows:
      - start: "2026-01-01T13:00:00Z"
        end: "2026-01-01T12:00:00Z"
`)
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected load error for reversed blackout window")
	}
	if !strings.Contains(err.Error(), "blackout_windows[0]") {
		t.Fatalf("error should identify the invalid blackout field: %v", err)
	}
}

func TestLoadTestingWindowRequiresAuthorizedWindowWhenEnabled(t *testing.T) {
	path := writeTestingWindowConfig(t, `  testing_window:
    enabled: true
    blackout_windows:
      - start: "2026-01-01T12:00:00Z"
        end: "2026-01-01T13:00:00Z"
`)
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "at least one authorized window") {
		t.Fatalf("expected missing authorized window error, got %v", err)
	}
}
