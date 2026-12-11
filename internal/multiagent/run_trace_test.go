package multiagent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kestrel/internal/config"

	"go.uber.org/zap"
)

func TestOpenRunTraceLoggerDisabledByDefault(t *testing.T) {
	t.Parallel()
	if l, closeFn := openRunTraceLogger(&config.Config{}, "run-1", zap.NewNop()); l != nil {
		t.Fatalf("an unset run_trace_dir must disable the trace, got %v", l)
	} else if closeFn == nil {
		t.Fatal("the close func must never be nil")
	}
	if l, _ := openRunTraceLogger(nil, "run-1", zap.NewNop()); l != nil {
		t.Fatal("a nil config must disable the trace")
	}
}

func TestOpenRunTraceLoggerTeesToRunFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cfg := &config.Config{}
	cfg.Log.Level = "info"
	cfg.Log.RunTraceDir = dir

	logger, closeFn := openRunTraceLogger(cfg, "conv-42", zap.NewNop())
	if logger == nil {
		t.Fatal("a configured run_trace_dir must yield a logger")
	}
	logger.Info("agent working")
	closeFn()

	path := filepath.Join(dir, "conv-42.trace.log")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read trace: %v", err)
	}
	if !strings.Contains(string(data), "agent working") {
		t.Fatalf("trace missing the line: %q", data)
	}
	if !strings.Contains(string(data), `"run":"conv-42"`) {
		t.Fatalf("trace line must be bound to the run: %q", data)
	}
}

func TestOpenRunTraceLoggerFailsOpen(t *testing.T) {
	t.Parallel()
	// A trace directory that is actually a regular file cannot be opened; the
	// helper must fall back rather than fail the run.
	dir := t.TempDir()
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatalf("seed blocker: %v", err)
	}
	cfg := &config.Config{}
	cfg.Log.RunTraceDir = blocker

	logger, closeFn := openRunTraceLogger(cfg, "conv-1", zap.NewNop())
	if logger != nil {
		t.Fatalf("an unopenable trace dir must fail open, got %v", logger)
	}
	closeFn() // must not panic

	// An unsafe run id (a path separator) is also a fail-open warning.
	cfg.Log.RunTraceDir = dir
	if l, _ := openRunTraceLogger(cfg, "a/b", zap.NewNop()); l != nil {
		t.Fatal("an unsafe run id must fail open")
	}
}
