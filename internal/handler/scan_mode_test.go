package handler

import (
	"testing"

	"kestrel/internal/config"
	"kestrel/internal/scanmode"

	"go.uber.org/zap"
)

func scanModeHandler(defaultMode string) *AgentHandler {
	cfg := &config.Config{}
	cfg.Agent.MaxIterations = 30
	cfg.Agent.ToolTimeoutMinutes = 10
	cfg.Scan.Mode = defaultMode
	return &AgentHandler{config: cfg, logger: zap.NewNop()}
}

func TestApplyRequestScanModeFallsBackToConfig(t *testing.T) {
	t.Parallel()
	h := scanModeHandler("deep")
	runCfg := &config.Config{}
	runCfg.Agent.MaxIterations = 30
	runCfg.Agent.ToolTimeoutMinutes = 10

	if err := h.applyRequestScanMode(runCfg, &ChatRequest{}, "conv-1"); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if runCfg.Agent.MaxIterations != 2000 || runCfg.Agent.ToolTimeoutMinutes != 30 {
		t.Fatalf("config.scan.mode was not applied: %+v", runCfg.Agent)
	}
	// The handler's own config must not have been touched.
	if h.config.Agent.MaxIterations != 30 {
		t.Fatalf("handler config mutated: %+v", h.config.Agent)
	}
}

func TestApplyRequestScanModeRequestWins(t *testing.T) {
	t.Parallel()
	h := scanModeHandler("deep")
	runCfg := &config.Config{}
	runCfg.Agent.ToolTimeoutMinutes = 10

	if err := h.applyRequestScanMode(runCfg, &ChatRequest{ScanMode: "Quick"}, "conv-1"); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if runCfg.Agent.ToolTimeoutMinutes != 2 {
		t.Fatalf("request tier should override config, got %d", runCfg.Agent.ToolTimeoutMinutes)
	}
}

func TestApplyRequestScanModeStandardIsNoop(t *testing.T) {
	t.Parallel()
	h := scanModeHandler("")
	runCfg := &config.Config{}
	runCfg.Agent.MaxIterations = 42
	if err := h.applyRequestScanMode(runCfg, nil, "conv-1"); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if runCfg.Agent.MaxIterations != 42 {
		t.Fatalf("standard must change nothing, got %d", runCfg.Agent.MaxIterations)
	}
}

func TestApplyRequestScanModeRejectsDiffAndUnknown(t *testing.T) {
	t.Parallel()
	h := scanModeHandler("")
	runCfg := &config.Config{}
	if err := h.applyRequestScanMode(runCfg, &ChatRequest{ScanMode: "diff"}, "conv-1"); err == nil {
		t.Fatal("diff must be rejected in the request path (it needs an enforced scope file)")
	}
	if err := h.applyRequestScanMode(runCfg, &ChatRequest{ScanMode: "turbo"}, "conv-1"); err == nil {
		t.Fatal("an unknown tier must be rejected")
	}
	if err := h.applyRequestScanMode(nil, &ChatRequest{}, "conv-1"); err == nil {
		t.Fatal("a nil run config must be rejected")
	}
}

func TestScanModeTierMatchesResolver(t *testing.T) {
	t.Parallel()
	// The handler must not grow its own notion of a tier: it applies the
	// resolver, so the two can never drift.
	h := scanModeHandler("quick")
	runCfg := &config.Config{}
	runCfg.Agent.ToolTimeoutMinutes = 10
	runCfg.MultiAgent.PlanExecuteLoopMaxIterations = 0
	want := &config.Config{}
	want.Agent.ToolTimeoutMinutes = 10
	want.MultiAgent.PlanExecuteLoopMaxIterations = 0
	if _, err := scanmode.Resolve(scanmode.Quick, want); err != nil {
		t.Fatal(err)
	}
	if err := h.applyRequestScanMode(runCfg, &ChatRequest{}, "conv-1"); err != nil {
		t.Fatal(err)
	}
	if runCfg.Agent.ToolTimeoutMinutes != want.Agent.ToolTimeoutMinutes ||
		runCfg.MultiAgent.PlanExecuteLoopMaxIterations != want.MultiAgent.PlanExecuteLoopMaxIterations ||
		runCfg.Agent.MaxIterations != want.Agent.MaxIterations {
		t.Fatalf("handler result %+v != resolver result %+v", *runCfg, *want)
	}
}
