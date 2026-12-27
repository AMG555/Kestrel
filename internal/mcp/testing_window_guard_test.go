package mcp

import (
	"context"
	"strings"
	"testing"
	"time"

	"kestrel/internal/testingwindow"
	"kestrel/internal/toolguard"

	"go.uber.org/zap"
)

func windowGuardForTest(t *testing.T, enabled bool, now time.Time) *testingwindow.Guard {
	t.Helper()
	g, err := testingwindow.New(testingwindow.Config{
		Enabled: enabled,
		AuthorizedWindows: []testingwindow.Window{{
			Start: "2026-01-01T09:00:00Z",
			End:   "2026-01-01T17:00:00Z",
		}},
		BlackoutWindows: []testingwindow.Window{{
			Start: "2026-01-01T12:00:00Z",
			End:   "2026-01-01T13:00:00Z",
		}},
	}, func() time.Time { return now })
	if err != nil {
		t.Fatalf("new guard: %v", err)
	}
	return g
}

func TestTestingWindowBlocksTargetToolOutsideWindow(t *testing.T) {
	toolguard.SetGlobalEgressGuard(nil)
	g := windowGuardForTest(t, true, time.Date(2026, 1, 1, 8, 0, 0, 0, time.UTC))
	srv := NewServer(zap.NewNop())
	srv.SetTestingWindow(g)

	ran := false
	srv.RegisterTool(Tool{Name: "http_request"}, func(context.Context, map[string]interface{}) (*ToolResult, error) {
		ran = true
		return &ToolResult{Content: []Content{{Type: "text", Text: "ok"}}}, nil
	})

	res, _, err := srv.CallTool(context.Background(), "http_request", map[string]interface{}{"url": "https://in.example.com"})
	if err != nil {
		t.Fatalf("CallTool error: %v", err)
	}
	if res == nil || !res.Blocked || !res.IsError {
		t.Fatalf("expected blocked result, got %+v", res)
	}
	if ran {
		t.Fatal("handler ran outside authorized testing window")
	}
	text := ToolResultPlainText(res)
	if !strings.Contains(text, "blocked by testing window") || !strings.Contains(text, "next window opens at 2026-01-01T09:00:00Z") {
		t.Fatalf("blocked text missing reason/next open: %q", text)
	}
}

func TestTestingWindowBlocksDuringBlackout(t *testing.T) {
	g := windowGuardForTest(t, true, time.Date(2026, 1, 1, 12, 30, 0, 0, time.UTC))
	res := testingWindowBlockedResult(g, "exec")
	if res == nil || !res.Blocked {
		t.Fatalf("blackout did not block exec: %+v", res)
	}
	text := ToolResultPlainText(res)
	if !strings.Contains(text, "blackout window active") || !strings.Contains(text, "2026-01-01T13:00:00Z") {
		t.Fatalf("blackout refusal text = %q", text)
	}
}

func TestTestingWindowAllowsTargetToolInsideWindow(t *testing.T) {
	g := windowGuardForTest(t, true, time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC))
	srv := NewServer(zap.NewNop())
	srv.SetTestingWindow(g)
	ran := false
	srv.RegisterTool(Tool{Name: "http_request"}, func(context.Context, map[string]interface{}) (*ToolResult, error) {
		ran = true
		return &ToolResult{Content: []Content{{Type: "text", Text: "ok"}}}, nil
	})
	res, _, err := srv.CallTool(context.Background(), "http_request", nil)
	if err != nil {
		t.Fatalf("CallTool error: %v", err)
	}
	if !ran || res == nil || res.Blocked || res.IsError {
		t.Fatalf("open window should allow tool: ran=%v res=%+v", ran, res)
	}
}

func TestTestingWindowExemptsBookkeepingAndLocalAnalyzers(t *testing.T) {
	g := windowGuardForTest(t, true, time.Date(2026, 1, 1, 8, 0, 0, 0, time.UTC))
	for _, tool := range []string{
		"record_vulnerability",
		"list_vulnerabilities",
		"dedupe_findings",
		"analyze_javascript_capture",
		"analyze_http_headers",
	} {
		if res := testingWindowBlockedResult(g, tool); res != nil {
			t.Fatalf("exempt tool %q was blocked: %s", tool, ToolResultPlainText(res))
		}
	}
	for _, tool := range []string{"exec", "shell", "http_request", "nmap", "browser_navigate"} {
		if res := testingWindowBlockedResult(g, tool); res == nil || !res.Blocked {
			t.Fatalf("target tool %q was not blocked: %+v", tool, res)
		}
	}
}

func TestTestingWindowDisabledOrNilIsInert(t *testing.T) {
	if got := testingWindowBlockedResult(nil, "http_request"); got != nil {
		t.Fatalf("nil guard blocked: %+v", got)
	}
	disabled := windowGuardForTest(t, false, time.Date(2026, 1, 1, 8, 0, 0, 0, time.UTC))
	if got := testingWindowBlockedResult(disabled, "http_request"); got != nil {
		t.Fatalf("disabled guard blocked: %+v", got)
	}
}

func TestTestingWindowFailsClosedOnZeroClock(t *testing.T) {
	g, err := testingwindow.New(testingwindow.Config{
		Enabled:           true,
		AuthorizedWindows: []testingwindow.Window{{Start: "2026-01-01T09:00:00Z", End: "2026-01-01T17:00:00Z"}},
	}, func() time.Time { return time.Time{} })
	if err != nil {
		t.Fatal(err)
	}
	res := testingWindowBlockedResult(g, "http_request")
	if res == nil || !res.Blocked || !strings.Contains(ToolResultPlainText(res), "zero time") {
		t.Fatalf("zero clock did not fail closed: %+v", res)
	}
}

func TestExternalMCPManagerTestingWindowCheck(t *testing.T) {
	mgr := NewExternalMCPManager(zap.NewNop())
	mgr.SetTestingWindow(windowGuardForTest(t, true, time.Date(2026, 1, 1, 8, 0, 0, 0, time.UTC)))
	res := mgr.checkToolGuard("external_scan", nil)
	if res == nil || !res.Blocked {
		t.Fatalf("external manager did not enforce testing window: %+v", res)
	}
	if got := mgr.checkToolGuard("record_vulnerability", nil); got != nil {
		t.Fatalf("external manager blocked bookkeeping: %+v", got)
	}
}
