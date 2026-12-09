package security

import (
	"context"
	"strings"
	"testing"
	"time"

	"kestrel/internal/config"
	"kestrel/internal/mcp"

	"go.uber.org/zap"
)

func TestResolveShellTimeoutSeconds(t *testing.T) {
	cases := []struct {
		in   int
		want int
	}{
		{0, 600},   // default
		{-1, 0},    // disabled
		{-5, 0},    // any negative disables
		{1, 1},     // custom
		{120, 120}, // custom
	}
	for _, c := range cases {
		if got := ResolveShellTimeoutSeconds(c.in); got != c.want {
			t.Errorf("ResolveShellTimeoutSeconds(%d) = %d, want %d", c.in, got, c.want)
		}
	}
}

func TestBoundShellDisabledReturnsCallerContext(t *testing.T) {
	executor, _ := setupTestExecutor(t)
	executor.SetShellTimeoutSeconds(-1)

	ctx := context.Background()
	cap := executor.boundShell(ctx)
	defer cap.Close()
	if cap.Context() != ctx {
		t.Fatal("disabled bound should return the caller context unchanged")
	}
	if cap.TimeoutSeconds() != 0 {
		t.Fatalf("disabled bound should report 0 seconds, got %d", cap.TimeoutSeconds())
	}
	if cap.TimedOut() {
		t.Fatal("disabled bound must never report a timeout")
	}
}

func TestFormatShellTimeout(t *testing.T) {
	body := FormatShellTimeout(30, "partial output")
	if !strings.Contains(body, "timed out after 30s") {
		t.Fatalf("body should name the timeout: %q", body)
	}
	if !strings.Contains(body, "agent.shell_timeout_seconds") {
		t.Fatalf("body should name the config knob: %q", body)
	}
	if !strings.Contains(body, "partial output") {
		t.Fatalf("body should retain partial output: %q", body)
	}
	if !IsCommandFailureResult(body) {
		t.Fatalf("timeout body must still read as a command failure: %q", body)
	}
}

// TestExecuteSystemCommandWallClockTimeout proves the executor terminates a
// command that keeps producing output but never finishes — the case the idle
// no-output watch cannot catch — even though the caller passed an unbounded
// context.
func TestExecuteSystemCommandWallClockTimeout(t *testing.T) {
	skipIfNoSh(t)
	executor, _ := setupTestExecutor(t)
	executor.SetShellTimeoutSeconds(1)

	start := time.Now()
	res, err := executor.executeSystemCommand(context.Background(), map[string]interface{}{
		"command": `i=0; while :; do echo tick-$i; i=$((i+1)); sleep 0.2; done`,
		"shell":   "sh",
	})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("executeSystemCommand: %v", err)
	}
	if res == nil || !res.IsError {
		t.Fatalf("expected an error result, got %+v", res)
	}
	if !strings.Contains(res.Content[0].Text, "timed out after 1s") {
		t.Fatalf("expected timeout message, got %q", res.Content[0].Text)
	}
	if elapsed > 8*time.Second {
		t.Fatalf("command should have been killed promptly, took %s", elapsed)
	}
}

// TestExecuteSystemCommandCallerCancelIsNotTimeout ensures a caller cancellation
// is reported as an ordinary failure, not mislabelled as an executor timeout.
func TestExecuteSystemCommandCallerCancelIsNotTimeout(t *testing.T) {
	skipIfNoSh(t)
	executor, _ := setupTestExecutor(t)
	executor.SetShellTimeoutSeconds(600) // far longer than the caller's own bound

	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(300*time.Millisecond, cancel)
	res, err := executor.executeSystemCommand(ctx, map[string]interface{}{
		"command": `i=0; while :; do echo tick; i=$((i+1)); sleep 0.2; done`,
		"shell":   "sh",
	})
	if err != nil {
		t.Fatalf("executeSystemCommand: %v", err)
	}
	if res == nil || !res.IsError {
		t.Fatalf("expected an error result, got %+v", res)
	}
	if strings.Contains(res.Content[0].Text, "timed out after") {
		t.Fatalf("caller cancel must not be reported as an executor timeout: %q", res.Content[0].Text)
	}
}

// TestExecuteToolWallClockTimeout covers the configured-tool path (not just the
// raw exec shell) so every registered tool shares the same universal bound.
func TestExecuteToolWallClockTimeout(t *testing.T) {
	logger := zap.NewNop()
	mcpServer := mcp.NewServer(logger)
	cfg := &config.SecurityConfig{
		Tools: []config.ToolConfig{
			{Name: "slowtool", Command: "sleep", Args: []string{"600"}, Enabled: true},
		},
	}
	executor := NewExecutor(cfg, mcpServer, logger)
	executor.SetShellTimeoutSeconds(1)

	res, err := executor.ExecuteTool(context.Background(), "slowtool", map[string]interface{}{})
	if err != nil {
		t.Fatalf("ExecuteTool: %v", err)
	}
	if res == nil || !res.IsError {
		t.Fatalf("expected an error result, got %+v", res)
	}
	if !strings.Contains(res.Content[0].Text, "timed out after 1s") {
		t.Fatalf("expected timeout message, got %q", res.Content[0].Text)
	}
}
