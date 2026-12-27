package doctor

import (
	"strings"
	"testing"
	"time"

	"kestrel/internal/config"
	"kestrel/internal/testingwindow"
)

func TestCheckTestingWindowDisabledIsOK(t *testing.T) {
	res := checkTestingWindowAt(&config.Config{}, time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC))
	if res.Status != StatusOK || !strings.Contains(res.Details, "off") {
		t.Fatalf("disabled testing window = %+v", res)
	}
}

func TestCheckTestingWindowOpenAndClosed(t *testing.T) {
	cfg := &config.Config{}
	cfg.Security.TestingWindow = testingwindow.Config{
		Enabled: true,
		AuthorizedWindows: []testingwindow.Window{{
			Start: "2026-01-01T09:00:00Z",
			End:   "2026-01-01T17:00:00Z",
		}},
		BlackoutWindows: []testingwindow.Window{{
			Start: "2026-01-01T12:00:00Z",
			End:   "2026-01-01T13:00:00Z",
		}},
	}

	open := checkTestingWindowAt(cfg, time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC))
	if open.Status != StatusOK || !strings.Contains(open.Details, "inside authorized") || !strings.Contains(open.Details, "1 authorized") {
		t.Fatalf("open testing window = %+v", open)
	}

	closed := checkTestingWindowAt(cfg, time.Date(2026, 1, 1, 18, 0, 0, 0, time.UTC))
	if closed.Status != StatusWarn || !strings.Contains(closed.Details, "outside authorized") {
		t.Fatalf("closed testing window should warn = %+v", closed)
	}
	if closed.Remediation == "" {
		t.Fatal("closed testing window warning needs remediation")
	}

	blackout := checkTestingWindowAt(cfg, time.Date(2026, 1, 1, 12, 30, 0, 0, time.UTC))
	if blackout.Status != StatusWarn || !strings.Contains(blackout.Details, "blackout window active") {
		t.Fatalf("blackout testing window should warn = %+v", blackout)
	}
}

func TestCheckTestingWindowInvalidConfigReportsFailure(t *testing.T) {
	cfg := &config.Config{}
	cfg.Security.TestingWindow = testingwindow.Config{
		Enabled: true,
		AuthorizedWindows: []testingwindow.Window{{
			Start: "2026-01-01T09:00:00",
			End:   "2026-01-01T17:00:00Z",
		}},
	}
	res := checkTestingWindowAt(cfg, time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC))
	if res.Status != StatusFail || !strings.Contains(res.Details, "invalid configuration") {
		t.Fatalf("invalid testing window = %+v", res)
	}
}
