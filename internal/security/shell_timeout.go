package security

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// shellTimeoutCap is the absolute wall-clock bound the executor places around a
// single shell/tool execution. It exists so that no command can hang a run even
// when the caller supplies an unbounded context — for example a direct stdio MCP
// session or a raw HTTP tool call that does not go through the agent's
// per-tool timeout. The idle no-output watch (ShellNoOutputTimeoutSeconds)
// catches a silent hang; this catches a command that is busy but never finishes.
type shellTimeoutCap struct {
	ctx    context.Context
	cancel context.CancelFunc
	secs   int
}

// boundShell derives a context bounded by the resolved shell timeout. A
// non-positive resolved timeout (disabled) returns the caller context unchanged
// and a no-op cancel. The returned cap's Close must always be called.
func (e *Executor) boundShell(ctx context.Context) *shellTimeoutCap {
	secs := ResolveShellTimeoutSeconds(e.shellTimeoutSec)
	if secs <= 0 || ctx == nil {
		return &shellTimeoutCap{ctx: ctx, cancel: func() {}}
	}
	child, cancel := context.WithTimeout(ctx, time.Duration(secs)*time.Second)
	return &shellTimeoutCap{ctx: child, cancel: cancel, secs: secs}
}

// Context returns the (possibly bounded) context to execute under.
func (c *shellTimeoutCap) Context() context.Context {
	if c == nil || c.ctx == nil {
		return context.Background()
	}
	return c.ctx
}

// Close releases the derived context. Safe to call on a nil cap.
func (c *shellTimeoutCap) Close() {
	if c != nil && c.cancel != nil {
		c.cancel()
	}
}

// TimedOut reports whether the executor's own wall-clock bound — rather than
// the caller cancelling or the command simply failing — is what ended the run.
// A caller-supplied deadline that fires first surfaces as context.Canceled, so
// it is deliberately not reported as an executor timeout.
func (c *shellTimeoutCap) TimedOut() bool {
	if c == nil || c.secs <= 0 || c.ctx == nil {
		return false
	}
	return errors.Is(c.ctx.Err(), context.DeadlineExceeded)
}

// TimeoutSeconds returns the resolved bound (0 when disabled).
func (c *shellTimeoutCap) TimeoutSeconds() int {
	if c == nil {
		return 0
	}
	return c.secs
}

// FormatShellTimeout builds the tool-result body for a command the wall-clock
// bound terminated. It stays in the same shape as FormatCommandFailureResult so
// downstream isError detection keeps working, but names the cause and the knob
// to change it.
func FormatShellTimeout(timeoutSeconds int, output string) string {
	line := fmt.Sprintf("command execution failed: timed out after %s and was terminated (agent.shell_timeout_seconds; set -1 to disable)", time.Duration(timeoutSeconds)*time.Second)
	output = strings.TrimSpace(output)
	if output == "" {
		return line
	}
	return fmt.Sprintf("%s\nOutput: %s", line, output)
}
