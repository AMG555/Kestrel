package scanmode

import (
	"strings"
	"testing"

	"kestrel/internal/config"
)

func baseCfg(maxIterations, toolTimeoutMinutes, loop int) *config.Config {
	c := &config.Config{}
	c.Agent.MaxIterations = maxIterations
	c.Agent.ToolTimeoutMinutes = toolTimeoutMinutes
	c.MultiAgent.PlanExecuteLoopMaxIterations = loop
	return c
}

func changeMap(changes []Change) map[string][2]string {
	out := make(map[string][2]string, len(changes))
	for _, c := range changes {
		out[c.Key] = [2]string{c.From, c.To}
	}
	return out
}

func TestParseVocabulary(t *testing.T) {
	t.Parallel()
	if got, err := Parse(""); err != nil || got != Standard {
		t.Fatalf("empty = %q, %v; want standard", got, err)
	}
	if got, err := Parse("  DEEP "); err != nil || got != Deep {
		t.Fatalf("case/space-insensitive parse failed: %q, %v", got, err)
	}
	if _, err := Parse("fast"); err == nil {
		t.Fatal("an unknown mode must be an error")
	}
	if got := strings.Join(Names(), ","); got != "quick,standard,deep,diff" {
		t.Fatalf("names = %q", got)
	}
	if IsDepth(Diff) {
		t.Fatal("diff is not a depth tier")
	}
}

func TestStandardChangesNothing(t *testing.T) {
	t.Parallel()
	cfg := baseCfg(30, 10, 0)
	changes, err := Resolve(Standard, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != 0 {
		t.Fatalf("standard must own nothing, got %v", changes)
	}
	if cfg.Agent.MaxIterations != 30 || cfg.Agent.ToolTimeoutMinutes != 10 || cfg.MultiAgent.PlanExecuteLoopMaxIterations != 0 {
		t.Fatalf("standard mutated the config: %+v", cfg)
	}
}

func TestQuickCapsTowardTheTier(t *testing.T) {
	t.Parallel()
	// Default-ish: 30 iterations (already under the cap), 10-minute tool time
	// and an unset plan-execute loop (Eino default 10).
	cfg := baseCfg(30, 10, 0)
	changes, err := Resolve(Quick, cfg)
	if err != nil {
		t.Fatal(err)
	}
	got := changeMap(changes)
	if _, ok := got["agent.max_iterations"]; ok {
		t.Fatalf("a value already under the cap must be left alone: %v", changes)
	}
	if v := got["agent.tool_timeout_minutes"]; v != [2]string{"10", "2"} {
		t.Fatalf("tool timeout change = %v", v)
	}
	if v := got["multi_agent.plan_execute_loop_max_iterations"]; v != [2]string{"10", "4"} {
		t.Fatalf("loop change = %v", v)
	}
	if cfg.Agent.ToolTimeoutMinutes != 2 || cfg.MultiAgent.PlanExecuteLoopMaxIterations != 4 {
		t.Fatalf("config not updated: %+v", cfg)
	}
}

func TestQuickRespectsATighterOperatorValue(t *testing.T) {
	t.Parallel()
	cfg := baseCfg(5, 1, 2)
	changes, err := Resolve(Quick, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != 0 {
		t.Fatalf("a value tighter than the tier must be kept, got %v", changes)
	}
}

func TestQuickCapsUnlimitedToolTimeout(t *testing.T) {
	t.Parallel()
	cfg := baseCfg(30, 0, 0) // 0 minutes = unlimited
	changes, err := Resolve(Quick, cfg)
	if err != nil {
		t.Fatal(err)
	}
	got := changeMap(changes)
	if v := got["agent.tool_timeout_minutes"]; v != [2]string{"0 (unlimited)", "2"} {
		t.Fatalf("unlimited must be capped under quick: %v", v)
	}
}

func TestDeepRaisesTowardTheTier(t *testing.T) {
	t.Parallel()
	cfg := baseCfg(30, 10, 0)
	changes, err := Resolve(Deep, cfg)
	if err != nil {
		t.Fatal(err)
	}
	got := changeMap(changes)
	if v := got["agent.max_iterations"]; v != [2]string{"30", "2000"} {
		t.Fatalf("iterations change = %v", v)
	}
	if v := got["agent.tool_timeout_minutes"]; v != [2]string{"10", "30"} {
		t.Fatalf("tool timeout change = %v", v)
	}
	if v := got["multi_agent.plan_execute_loop_max_iterations"]; v != [2]string{"10", "25"} {
		t.Fatalf("loop change = %v", v)
	}
}

func TestDeepKeepsUnlimitedToolTimeout(t *testing.T) {
	t.Parallel()
	cfg := baseCfg(5000, 0, 30) // already deep enough / unlimited
	changes, err := Resolve(Deep, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != 0 {
		t.Fatalf("deep must not tighten, got %v", changes)
	}
}

func TestZeroIterationsComparedAsFallback(t *testing.T) {
	t.Parallel()
	// 0 means "use the runtime default" (3000): quick caps it, deep leaves it.
	quick := baseCfg(0, 10, 0)
	if changes, err := Resolve(Quick, quick); err != nil {
		t.Fatal(err)
	} else if v := changeMap(changes)["agent.max_iterations"]; v != [2]string{"3000", "200"} {
		t.Fatalf("quick fallback change = %v", v)
	}
	deep := baseCfg(0, 10, 0)
	if changes, err := Resolve(Deep, deep); err != nil {
		t.Fatal(err)
	} else if _, ok := changeMap(changes)["agent.max_iterations"]; ok {
		t.Fatalf("3000 already exceeds the deep floor: %v", changes)
	}
}

func TestDiffIsQuickPlusScope(t *testing.T) {
	t.Parallel()
	tier, ok := Lookup(Diff)
	if !ok || !tier.RequiresScope {
		t.Fatalf("diff must require a scope: %+v", tier)
	}
	cfg := baseCfg(30, 10, 0)
	changes, err := Resolve(Diff, cfg)
	if err != nil {
		t.Fatal(err)
	}
	// The same ceilings as quick.
	got := changeMap(changes)
	if v := got["agent.tool_timeout_minutes"]; v != [2]string{"10", "2"} {
		t.Fatalf("diff must apply quick ceilings: %v", v)
	}
	if _, ok := got["multi_agent.plan_execute_loop_max_iterations"]; !ok {
		t.Fatalf("diff must apply quick ceilings: %v", changes)
	}
}

func TestPreviewDoesNotMutate(t *testing.T) {
	t.Parallel()
	cfg := baseCfg(30, 10, 0)
	changes, err := Preview(Deep, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) == 0 {
		t.Fatal("preview should report the changes deep would make")
	}
	if cfg.Agent.MaxIterations != 30 || cfg.Agent.ToolTimeoutMinutes != 10 {
		t.Fatalf("preview mutated the source config: %+v", cfg)
	}
}

func TestResolveErrors(t *testing.T) {
	t.Parallel()
	if _, err := Resolve(Mode("turbo"), baseCfg(1, 1, 1)); err == nil {
		t.Fatal("an unknown mode must be an error")
	}
	if _, err := Resolve(Quick, nil); err == nil {
		t.Fatal("a nil config must be an error")
	}
}
