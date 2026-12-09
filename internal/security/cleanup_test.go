package security

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestCleanupRunsInReverseOrder(t *testing.T) {
	scope := NewProcessScope()
	ctx := WithProcessScope(context.Background(), scope)

	var mu sync.Mutex
	var order []string
	record := func(name string) CleanupFunc {
		return func(context.Context) error {
			mu.Lock()
			order = append(order, name)
			mu.Unlock()
			return nil
		}
	}
	for _, name := range []string{"first", "second", "third"} {
		if _, err := RegisterCleanup(ctx, name, record(name)); err != nil {
			t.Fatalf("register %s: %v", name, err)
		}
	}

	if err := scope.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	want := []string{"third", "second", "first"}
	if len(order) != len(want) {
		t.Fatalf("expected %d cleanups to run, got %v", len(want), order)
	}
	for i := range want {
		if order[i] != want[i] {
			t.Fatalf("cleanup order = %v, want %v", order, want)
		}
	}
}

func TestCleanupRunsOnDetachedContextAfterTaskCancel(t *testing.T) {
	scope := NewProcessScope()
	taskCtx, cancelTask := context.WithCancel(WithProcessScope(context.Background(), scope))

	ran := make(chan error, 1)
	if _, err := RegisterCleanup(taskCtx, "detached", func(cleanupCtx context.Context) error {
		if err := cleanupCtx.Err(); err != nil {
			ran <- err
			return err
		}
		ran <- nil
		return nil
	}); err != nil {
		t.Fatalf("register: %v", err)
	}

	// The task context is cancelled before teardown; cleanup must still run on a
	// live context.
	cancelTask()
	if err := scope.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	select {
	case err := <-ran:
		if err != nil {
			t.Fatalf("cleanup saw a cancelled context: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cleanup did not run")
	}
}

func TestCleanupPanicDoesNotStopOthers(t *testing.T) {
	scope := NewProcessScope()
	ctx := WithProcessScope(context.Background(), scope)

	ran := 0
	if _, err := RegisterCleanup(ctx, "ok-1", func(context.Context) error { ran++; return nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := RegisterCleanup(ctx, "boom", func(context.Context) error { panic("kaboom") }); err != nil {
		t.Fatal(err)
	}
	if _, err := RegisterCleanup(ctx, "ok-2", func(context.Context) error { ran++; return nil }); err != nil {
		t.Fatal(err)
	}

	err := scope.Close()
	if err == nil {
		t.Fatal("expected the panicking cleanup to surface an error")
	}
	if !strings.Contains(err.Error(), "panicked") {
		t.Fatalf("panic should be reported, got: %v", err)
	}
	if ran != 2 {
		t.Fatalf("expected the two healthy cleanups to run, got %d", ran)
	}
}

func TestCleanupErrorAggregatedAndContinues(t *testing.T) {
	scope := NewProcessScope()
	ctx := WithProcessScope(context.Background(), scope)

	var mu sync.Mutex
	var ran []string
	mk := func(name string, fail bool) CleanupFunc {
		return func(context.Context) error {
			mu.Lock()
			ran = append(ran, name)
			mu.Unlock()
			if fail {
				return errors.New(name + " failed")
			}
			return nil
		}
	}
	if _, err := RegisterCleanup(ctx, "a", mk("a", true)); err != nil {
		t.Fatal(err)
	}
	if _, err := RegisterCleanup(ctx, "b", mk("b", false)); err != nil {
		t.Fatal(err)
	}
	if _, err := RegisterCleanup(ctx, "c", mk("c", true)); err != nil {
		t.Fatal(err)
	}

	err := scope.Close()
	if err == nil {
		t.Fatal("expected joined cleanup errors")
	}
	if len(ran) != 3 {
		t.Fatalf("every cleanup must run even after a failure, ran=%v", ran)
	}
	if !strings.Contains(err.Error(), "a failed") || !strings.Contains(err.Error(), "c failed") {
		t.Fatalf("expected both failures joined, got: %v", err)
	}
}

func TestUnregisterPreventsCleanup(t *testing.T) {
	scope := NewProcessScope()
	ctx := WithProcessScope(context.Background(), scope)

	calls := 0
	unregister, err := RegisterCleanup(ctx, "cancelled", func(context.Context) error { calls++; return nil })
	if err != nil {
		t.Fatal(err)
	}
	unregister()
	unregister() // idempotent.

	if err := scope.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if calls != 0 {
		t.Fatalf("unregistered cleanup ran %d times", calls)
	}
}

func TestRegisterCleanupAfterSealRejected(t *testing.T) {
	scope := NewProcessScope()
	ctx := WithProcessScope(context.Background(), scope)
	scope.Seal()

	if _, err := RegisterCleanup(ctx, "late", func(context.Context) error { return nil }); !errors.Is(err, ErrProcessScopeClosed) {
		t.Fatalf("expected ErrProcessScopeClosed, got %v", err)
	}
}

func TestRegisterCleanupWithoutTask(t *testing.T) {
	if _, err := RegisterCleanup(context.Background(), "orphan", func(context.Context) error { return nil }); !errors.Is(err, ErrCleanupNeedsTask) {
		t.Fatalf("expected ErrCleanupNeedsTask, got %v", err)
	}
}

func TestCleanupRunsOnceAcrossRepeatedClose(t *testing.T) {
	scope := NewProcessScope()
	ctx := WithProcessScope(context.Background(), scope)

	calls := 0
	var mu sync.Mutex
	if _, err := RegisterCleanup(ctx, "once", func(context.Context) error {
		mu.Lock()
		calls++
		mu.Unlock()
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	if err := scope.Close(); err != nil {
		t.Fatalf("first close: %v", err)
	}
	_ = scope.Close()
	if calls != 1 {
		t.Fatalf("cleanup ran %d times across repeated Close", calls)
	}
}

func TestCleanupBudgetSkipsWhenExhausted(t *testing.T) {
	prevTimeout := defaultCleanupTimeout
	defaultCleanupTimeout = 50 * time.Millisecond
	t.Cleanup(func() { defaultCleanupTimeout = prevTimeout })

	scope := NewProcessScope()
	ctx := WithProcessScope(context.Background(), scope)

	// A cleanup that hangs must be cut off by its own deadline rather than
	// holding task completion open forever.
	var sawDeadline bool
	if _, err := RegisterCleanup(ctx, "hang", func(cleanupCtx context.Context) error {
		<-cleanupCtx.Done()
		sawDeadline = errors.Is(cleanupCtx.Err(), context.DeadlineExceeded)
		return cleanupCtx.Err()
	}); err != nil {
		t.Fatal(err)
	}
	err := scope.Close()
	if err == nil {
		t.Fatal("expected the hung, deadline-bounded cleanup to report an error")
	}
	if !sawDeadline {
		t.Fatal("cleanup was not cut off by its own deadline")
	}
}

func TestCleanupCountTracksRegistry(t *testing.T) {
	scope := NewProcessScope()
	ctx := WithProcessScope(context.Background(), scope)
	if scope.cleanupCount() != 0 {
		t.Fatalf("new scope should have no cleanups")
	}
	if _, err := RegisterCleanup(ctx, "x", func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if scope.cleanupCount() != 1 {
		t.Fatalf("expected 1 registered cleanup, got %d", scope.cleanupCount())
	}
}
