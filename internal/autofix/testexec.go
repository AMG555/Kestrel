package autofix

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"kestrel/internal/toolsandbox"
)

// runTestCommand executes one operator-allowlisted test command in the
// disposable patched copy. The command runs through the system shell because
// configured commands are operator-authored command lines, not argv arrays.
// It receives a scrubbed environment (no ambient credentials beyond PATH/LANG/
// LC_ALL/TZ/TERM and scratch HOME/TMPDIR/TMP/TEMP), writes its own output into a
// bounded capped buffer, and is killed as a process group on timeout or context
// cancellation. Output is credential-redacted before being returned.
func runTestCommand(ctx context.Context, sb *toolsandbox.Sandbox, workDir, scratchDir, command string, timeout time.Duration) (TestResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return TestResult{}, err
	}
	shell, shellFlag := "/bin/sh", "-c"
	if runtime.GOOS == "windows" {
		shell, shellFlag = "cmd.exe", "/C"
	}
	cmd := exec.Command(shell, shellFlag, command)
	out := &cappedBuffer{max: MaxCommandOutputBytes}
	cmd.Stdout = out
	cmd.Stderr = out
	// Set the process group before Prepare: a uid/gid remap reuses the same
	// SysProcAttr, and the whole process tree must remain killable as a group.
	configureProcessGroup(cmd)
	if err := sb.Prepare(cmd); err != nil {
		return TestResult{}, fmt.Errorf("autofix: prepare test command: %w", err)
	}
	cmd.Dir = workDir
	cmd.Env = scrubbedEnv(scratchDir)
	cmd.WaitDelay = 2 * time.Second

	started := time.Now()
	if err := cmd.Start(); err != nil {
		return TestResult{
			Command:    RedactText(command),
			ExitCode:   -1,
			Passed:     false,
			DurationMS: time.Since(started).Milliseconds(),
			Output:     RedactText("failed to start test command: " + sanitizeCommandError(err.Error(), workDir)),
		}, nil
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	var waitErr error
	timedOut := false
	canceled := false
	select {
	case waitErr = <-done:
	case <-timer.C:
		timedOut = true
		_ = killProcessGroup(cmd)
		waitErr = waitForDone(done, 5*time.Second)
	case <-ctx.Done():
		canceled = true
		_ = killProcessGroup(cmd)
		waitErr = waitForDone(done, 5*time.Second)
	}
	if canceled {
		if waitErr == nil {
			return TestResult{}, ctx.Err()
		}
		return TestResult{}, ctx.Err()
	}

	exitCode := 0
	if waitErr != nil {
		exitCode = -1
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			exitCode = exitErr.ExitCode()
		}
	}
	if timedOut {
		exitCode = -1
	}
	redacted := RedactText(out.String())
	// Captured output may mention the disposable scratch/work directory; keep
	// host paths out of stored and returned test output.
	workRoot := filepath.Dir(workDir)
	for _, pair := range []struct{ from, to string }{
		{workDir, "<disposable_work_dir>"},
		{scratchDir, "<disposable_scratch_dir>"},
		{workRoot, "<disposable_dir>"},
	} {
		if pair.from != "" && pair.from != "/" && pair.from != "." {
			redacted = strings.ReplaceAll(redacted, pair.from, pair.to)
			redacted = strings.ReplaceAll(redacted, filepath.ToSlash(pair.from), pair.to)
		}
	}
	truncated := out.Truncated()
	if len(redacted) > MaxCommandOutputBytes {
		redacted = truncateUTF8(redacted, MaxCommandOutputBytes)
		truncated = true
	}
	return TestResult{
		Command:         RedactText(command),
		ExitCode:        exitCode,
		Passed:          !timedOut && exitCode == 0,
		TimedOut:        timedOut,
		DurationMS:      time.Since(started).Milliseconds(),
		Output:          redacted,
		OutputTruncated: truncated,
	}, nil
}

func waitForDone(done <-chan error, timeout time.Duration) error {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case err := <-done:
		return err
	case <-timer.C:
		return fmt.Errorf("test command did not exit after kill")
	}
}

// scrubbedEnv builds the minimal environment for a test command from the
// current process environment. Only PATH/LANG/LC_ALL/TZ/TERM are inherited; all
// credential-bearing variables and other ambient configuration are dropped and
// HOME/TMPDIR/TMP/TEMP point at the disposable scratch directory.
func scrubbedEnv(scratchDir string) []string {
	allowed := map[string]bool{
		"PATH": true, "LANG": true, "LC_ALL": true, "TZ": true, "TERM": true,
	}
	env := make([]string, 0, len(allowed)+4)
	seen := make(map[string]bool, len(allowed))
	for _, kv := range os.Environ() {
		key, _, ok := strings.Cut(kv, "=")
		if !ok || !allowed[key] || seen[key] {
			continue
		}
		seen[key] = true
		env = append(env, kv)
	}
	if !seen["PATH"] {
		env = append(env, "PATH=/usr/local/bin:/usr/bin:/bin")
	}
	env = append(env,
		"HOME="+scratchDir,
		"TMPDIR="+scratchDir,
		"TMP="+scratchDir,
		"TEMP="+scratchDir,
	)
	return env
}

// cappedBuffer is a concurrency-safe writer that keeps at most max bytes and
// records whether anything was dropped. Write always reports success with the
// full input length so a child process never fails just because its output was
// bounded; it simply processes only the retained prefix.
type cappedBuffer struct {
	mu        sync.Mutex
	buf       strings.Builder
	max       int
	truncated bool
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(p) == 0 {
		return 0, nil
	}
	if b.max <= 0 {
		b.truncated = true
		return len(p), nil
	}
	room := b.max - b.buf.Len()
	if room > 0 {
		if len(p) > room {
			_, _ = b.buf.Write(p[:room])
			b.truncated = true
		} else {
			_, _ = b.buf.Write(p)
		}
	} else {
		b.truncated = true
	}
	return len(p), nil
}

func (b *cappedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (b *cappedBuffer) Truncated() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.truncated
}

func sanitizeCommandError(msg, workDir string) string {
	if workDir != "" && workDir != "/" && workDir != "." {
		msg = strings.ReplaceAll(msg, workDir, "<disposable_work_dir>")
		parent := filepath.Dir(workDir)
		if parent != "" && parent != "/" && parent != "." {
			msg = strings.ReplaceAll(msg, parent, "<disposable_dir>")
		}
	}
	return msg
}
