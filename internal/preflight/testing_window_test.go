package preflight

import (
	"context"
	"strings"
	"testing"
	"time"

	"kestrel/internal/config"
	"kestrel/internal/testingwindow"
)

func TestPreflightTestingWindowDisabledIsOK(t *testing.T) {
	rep := Run(context.Background(), Options{Config: &config.Config{}})
	c := findPreflightCheck(t, rep, "Testing Window")
	if c.Status != StatusOK || !strings.Contains(c.Details, "off") {
		t.Fatalf("disabled testing window check = %+v", c)
	}
}

func TestPreflightTestingWindowOpenAndClosed(t *testing.T) {
	cfg := &config.Config{}
	cfg.Security.TestingWindow = testingwindow.Config{
		Enabled: true,
		AuthorizedWindows: []testingwindow.Window{{
			Start: "2026-01-01T09:00:00Z",
			End:   "2026-01-01T17:00:00Z",
		}},
	}
	open := checkTestingWindowAt(cfg, time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC))
	if open.Status != StatusOK || !strings.Contains(open.Details, "inside authorized") {
		t.Fatalf("open testing window = %+v", open)
	}
	closed := checkTestingWindowAt(cfg, time.Date(2026, 1, 1, 18, 0, 0, 0, time.UTC))
	if closed.Status != StatusFail || !strings.Contains(closed.Details, "outside authorized") {
		t.Fatalf("closed testing window should fail = %+v", closed)
	}
	if closed.Remediation == "" {
		t.Fatal("closed testing window failure needs remediation")
	}
	blackoutCfg := &config.Config{}
	blackoutCfg.Security.TestingWindow = testingwindow.Config{
		Enabled:           true,
		AuthorizedWindows: cfg.Security.TestingWindow.AuthorizedWindows,
		BlackoutWindows: []testingwindow.Window{{
			Start: "2026-01-01T12:00:00Z",
			End:   "2026-01-01T13:00:00Z",
		}},
	}
	blackout := checkTestingWindowAt(blackoutCfg, time.Date(2026, 1, 1, 12, 30, 0, 0, time.UTC))
	if blackout.Status != StatusFail || !strings.Contains(blackout.Details, "blackout window active") {
		t.Fatalf("blackout testing window should fail = %+v", blackout)
	}
}

func TestPreflightTestingWindowInvalidConfigFails(t *testing.T) {
	cfg := &config.Config{}
	cfg.Security.TestingWindow = testingwindow.Config{
		Enabled: true,
		AuthorizedWindows: []testingwindow.Window{{
			Start: "2026-01-01T09:00:00",
			End:   "2026-01-01T17:00:00Z",
		}},
	}
	c := checkTestingWindowAt(cfg, time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC))
	if c.Status != StatusFail || !strings.Contains(c.Details, "invalid configuration") {
		t.Fatalf("invalid testing window check = %+v", c)
	}
}

func TestPreflightRunBlocksWhenTestingWindowClosed(t *testing.T) {
	// A schedule entirely in the past is closed at any realistic test time.
	cfg := &config.Config{}
	cfg.Database.Path = t.TempDir() + "/preflight.db"
	cfg.AI.Channels = map[string]config.AIChannelConfig{"default": {APIKey: "sk-test"}}
	cfg.Security.TestingWindow = testingwindow.Config{
		Enabled: true,
		AuthorizedWindows: []testingwindow.Window{{
			Start: "2000-01-01T09:00:00Z",
			End:   "2000-01-01T17:00:00Z",
		}},
	}
	rep := Run(context.Background(), Options{Config: cfg, RequiredPrograms: []string{}})
	if rep.OK {
		t.Fatal("preflight should block when the testing window is closed")
	}
	c := findPreflightCheck(t, rep, "Testing Window")
	if c.Status != StatusFail {
		t.Fatalf("closed testing window check = %+v", c)
	}
}
