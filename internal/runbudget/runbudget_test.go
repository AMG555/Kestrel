package runbudget

import (
	"context"
	"testing"
	"time"

	"kestrel/internal/budget"
)

// clearRegistry empties the process-wide registry so tests do not leak into each
// other. The test file is in package runbudget, so it can reset the map directly.
func clearRegistry() {
	mu.Lock()
	runs = map[string]*budget.Guard{}
	mu.Unlock()
}

func TestRegisterAndUnregister(t *testing.T) {
	clearRegistry()
	t.Cleanup(clearRegistry)

	g := budget.NewGuard(budget.Policy{LimitUSD: 1, Mode: budget.ModePause})
	unregister := Register("conv-1", g)
	defer unregister()

	if len(List()) != 1 {
		t.Fatalf("List = %+v, want one run", List())
	}

	unregister()
	if len(List()) != 0 {
		t.Fatalf("List after unregister = %+v, want empty", List())
	}

	// A no-op registration is safe and leaves nothing behind.
	Register("", g)()
	Register("conv-2", nil)()
	if len(List()) != 0 {
		t.Fatalf("no-op registration left entries: %+v", List())
	}
}

func TestUnregisterDoesNotDropReusedID(t *testing.T) {
	clearRegistry()
	t.Cleanup(clearRegistry)

	first := budget.NewGuard(budget.Policy{LimitUSD: 1})
	unregisterFirst := Register("conv-x", first)

	second := budget.NewGuard(budget.Policy{LimitUSD: 2})
	Register("conv-x", second)

	// The first run's deferred cleanup must not unmap the second run's guard.
	unregisterFirst()

	states := List()
	if len(states) != 1 || states[0].LimitUSD != 2 {
		t.Fatalf("List = %+v, want only the second guard (limit 2)", states)
	}
}

func TestResumeRaisesAndUnparks(t *testing.T) {
	clearRegistry()
	t.Cleanup(clearRegistry)

	g := budget.NewGuard(budget.Policy{LimitUSD: 1, Mode: budget.ModePause})
	if d := g.Observe(1, true); d != budget.DecisionPause {
		t.Fatalf("observe = %q, want pause", d)
	}
	Register("conv-2", g)

	paused := Paused()
	if len(paused) != 1 || !paused[0].Paused || paused[0].Mode != "pause" {
		t.Fatalf("Paused = %+v, want one paused pause-mode run", paused)
	}

	state, found := Resume("conv-2", 5)
	if !found {
		t.Fatal("Resume did not find the active run")
	}
	if state.LimitUSD != 5 || state.Paused {
		t.Fatalf("post-resume state = %+v, want limit 5 and unpaused", state)
	}
	if g.Blocked() {
		t.Fatal("the guard should be unblocked after a sufficient raise")
	}

	// An insufficient raise leaves the run parked.
	g.Raise(1) // shrink back under spend so it is blocked again
	state, found = Resume("conv-2", 0.5)
	if !found || !state.Paused {
		t.Fatalf("insufficient raise state = %+v found=%v, want still paused", state, found)
	}

	if _, found := Resume("missing", 5); found {
		t.Fatal("Resume of an unknown run must report not-found")
	}
	if _, found := Resume("  ", 5); found {
		t.Fatal("Resume of an empty run id must report not-found")
	}
}

func TestResumeWakesAwaitBudget(t *testing.T) {
	clearRegistry()
	t.Cleanup(clearRegistry)

	g := budget.NewGuard(budget.Policy{LimitUSD: 1, Mode: budget.ModePause})
	g.Observe(1, true)
	Register("conv-3", g)

	done := make(chan error, 1)
	go func() { done <- g.AwaitBudget(context.Background()) }()
	time.Sleep(10 * time.Millisecond)

	Resume("conv-3", 3)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("AwaitBudget after Resume = %v, want nil", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Resume did not wake AwaitBudget")
	}
}
