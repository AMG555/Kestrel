package security

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"sync"
	"time"

	"kestrel/internal/processguard"
	"kestrel/internal/toolsandbox"

	"github.com/google/uuid"
)

var ErrProcessScopeClosed = errors.New("task is ending; new processes are not allowed")
var ErrBackgroundNeedsTask = errors.New("background commands require a managed task")
var ErrSandboxNeedsTask = errors.New("tool sandbox mode is required; commands must run in a managed task")
var ErrSandboxInactive = errors.New("tool sandbox mode is required but the task has no active sandbox")

type processScopeKey struct{}

// ProcessScope owns local commands for one task run, including background work.
// Ownership is carried by context values, so MCP's WithoutCancel retains it.
// Start and Seal serialize under the same lock: no process can escape cleanup
// by starting between the final snapshot and task completion.
type ProcessScope struct {
	ID       string
	mu       sync.Mutex
	closed   bool
	sessions map[*ShellSession]struct{}
	guard    processguard.Group
	guardErr error
	closeMu  sync.Mutex
	// cleanups holds registered undos (see cleanup.go), run in reverse order by
	// Close. cleanupSeq assigns each entry a stable id for unregister.
	cleanups   []cleanupEntry
	cleanupSeq uint64
	// sandbox is the run's ephemeral tool sandbox (see internal/toolsandbox); it
	// is inert unless the sandbox is configured on. sandboxErr records a sandbox
	// that could not be built, so readiness is refused rather than a tool being
	// run unsandboxed.
	sandbox    *toolsandbox.Sandbox
	sandboxErr error
}

func NewProcessScope() *ProcessScope {
	s := &ProcessScope{ID: uuid.NewString(), sessions: make(map[*ShellSession]struct{})}
	sb, err := toolsandbox.New(s.ID)
	if err != nil {
		s.sandboxErr = err
		return s
	}
	s.sandbox = sb
	if sb.Dir() != "" {
		// Register the ephemeral directory's removal as a run undo, so it is
		// torn down on success, failure, cancel or timeout with the rest.
		_, _ = s.registerCleanup("tool-sandbox", func(context.Context) error { return sb.Close() })
	}
	return s
}

func WithProcessScope(ctx context.Context, scope *ProcessScope) context.Context {
	return context.WithValue(ctx, processScopeKey{}, scope)
}

func ProcessScopeFromContext(ctx context.Context) *ProcessScope {
	if ctx == nil {
		return nil
	}
	scope, _ := ctx.Value(processScopeKey{}).(*ProcessScope)
	return scope
}

func (s *ProcessScope) Seal() {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
}

func startShellSessionContext(ctx context.Context, cmd *exec.Cmd, start func() error) (*ShellSession, error) {
	scope := ProcessScopeFromContext(ctx)
	if scope != nil {
		scope.mu.Lock()
		defer scope.mu.Unlock()
		if scope.closed {
			return nil, ErrProcessScopeClosed
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Required mode is fail-closed at the shell choke point too: the per-run
	// sandbox lives on ProcessScope, so a command started without one cannot be
	// confined and must be refused instead of running on the host.
	if toolsandbox.Required() {
		if scope == nil {
			return nil, ErrSandboxNeedsTask
		}
		if scope.sandboxErr != nil {
			return nil, scope.sandboxErr
		}
		if scope.sandbox == nil || scope.sandbox.Level() == toolsandbox.LevelNone {
			return nil, ErrSandboxInactive
		}
	}
	if err := prepareShellCmdSession(cmd); err != nil {
		return nil, err
	}

	var launch *processguard.Launch
	if scope != nil {
		// The sandbox is applied before the process guard so the tool's working
		// directory, identity and confinement are all in place before the guard
		// establishes containment. A sandbox that could not be built is refused
		// here rather than letting a tool run without it.
		if scope.sandboxErr != nil {
			return nil, scope.sandboxErr
		}
		if scope.sandbox != nil {
			if err := scope.sandbox.Prepare(cmd); err != nil {
				return nil, err
			}
		}
		if scope.guard == nil && scope.guardErr == nil {
			scope.guard, scope.guardErr = processguard.New(scope.ID)
		}
		if scope.guardErr != nil {
			return nil, scope.guardErr
		}
		var err error
		launch, err = scope.guard.Prepare(cmd)
		if err != nil {
			return nil, err
		}
		defer launch.Dispose()
	}
	// Bound Go's output-copy goroutines when descendants inherit a pipe.
	if cmd.WaitDelay == 0 {
		cmd.WaitDelay = 2 * time.Second
	}
	if err := start(); err != nil {
		return nil, err
	}
	if launch != nil {
		if err := launch.Commit(); err != nil {
			terminateProcessGroup(cmd.Process.Pid, cmd)
			_ = cmd.Wait()
			if scope != nil {
				_ = scope.guard.Release(cmd.Process.Pid)
			}
			return nil, err
		}
	}
	session := &ShellSession{Cmd: cmd, rootPID: cmd.Process.Pid, scope: scope, done: make(chan struct{})}
	if scope != nil {
		scope.sessions[session] = struct{}{}
	}
	return session, nil
}

// Close seals the scope, asks every process group to exit, then escalates to
// SIGKILL. It waits for command reaping, with one shared deadline, not N timeouts.
// Failed entries remain owned, permitting a later Close to retry cleanup.
func (s *ProcessScope) Close() error {
	if s == nil {
		return nil
	}
	s.closeMu.Lock()
	defer s.closeMu.Unlock()
	s.mu.Lock()
	s.closed = true
	sessions := make([]*ShellSession, 0, len(s.sessions))
	for session := range s.sessions {
		sessions = append(sessions, session)
	}
	s.mu.Unlock()
	// Registered undos run regardless of how the task ended (success, failure,
	// cancel or timeout), on a detached context, in reverse registration order.
	if len(sessions) == 0 {
		guardErr := s.closeGuard()
		return errors.Join(guardErr, s.drainCleanups())
	}
	for _, session := range sessions {
		session.signal(false)
	}
	if waitShellSessions(sessions, 3*time.Second) {
		guardErr := s.closeGuard()
		return errors.Join(guardErr, s.drainCleanups())
	}
	for _, session := range sessions {
		session.Terminate()
	}
	guardErr := s.closeGuard()
	if waitShellSessions(sessions, 3*time.Second) {
		return errors.Join(guardErr, s.drainCleanups())
	}
	remaining := make([]int, 0, len(sessions))
	for _, session := range sessions {
		if !session.tryComplete() {
			remaining = append(remaining, session.rootPID)
		}
	}
	timeoutErr := fmt.Errorf("task %s: process cleanup timed out (process groups %v)", s.ID, remaining)
	return errors.Join(timeoutErr, s.drainCleanups())
}

func waitShellSessions(sessions []*ShellSession, timeout time.Duration) bool {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		complete := true
		for _, session := range sessions {
			if !session.tryComplete() {
				complete = false
			}
		}
		if complete {
			return true
		}
		select {
		case <-deadline.C:
			return false
		case <-ticker.C:
		}
	}

}

// StartManagedBackground returns promptly while retaining task ownership. The
// shell executes the job in the foreground internally, keeping a waitable root
// alive; tool completion must not cancel the job's lifetime.
func StartManagedBackground(ctx context.Context, shell, command, dir string) (*ShellSession, error) {
	if ProcessScopeFromContext(ctx) == nil {
		return nil, ErrBackgroundNeedsTask
	}
	cmd := exec.Command(shell, "-c", PrepareShellCommandForExecute(command))
	cmd.Dir = dir
	ConfigureShellCmdForAgentExecute(cmd)
	// Nil output streams use /dev/null; background output cannot hold tool pipes.
	session, err := StartShellSessionContext(ctx, cmd)
	if err != nil {
		return nil, err
	}
	go func() { _ = session.Wait() }()
	return session, nil
}

func (s *ProcessScope) closeGuard() error {
	if s.guard == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return s.guard.Close(ctx)
}

func (s *ProcessScope) IsolationBackend() string {
	if s == nil {
		return "none"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.guard != nil {
		return s.guard.Name()
	}
	if s.guardErr != nil {
		return "unavailable"
	}
	return "pending"
}

// SandboxLevel reports how strongly this run's ephemeral tool sandbox is
// enforced ("none", "dir", "read-only" or "full"), for a status line or a
// doctor check.
func (s *ProcessScope) SandboxLevel() string {
	if s == nil || s.sandbox == nil {
		return string(toolsandbox.LevelNone)
	}
	return string(s.sandbox.Level())
}
