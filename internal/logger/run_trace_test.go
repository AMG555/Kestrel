package logger

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

func TestTracePathValidatesRunID(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if _, err := TracePath("", "run-1"); err == nil {
		t.Fatal("an empty directory must be rejected")
	}
	if _, err := TracePath(dir, "  "); err == nil {
		t.Fatal("an empty run id must be rejected")
	}
	// A run id may not escape the trace directory.
	for _, bad := range []string{"a/b", "a\\b", "..", ".", "../evil", "run id", "run\x00id"} {
		if _, err := TracePath(dir, bad); err == nil {
			t.Fatalf("unsafe run id %q must be rejected", bad)
		}
	}
	got, err := TracePath(dir, "run-1.2_ok")
	if err != nil {
		t.Fatalf("safe run id rejected: %v", err)
	}
	if want := filepath.Join(dir, "run-1.2_ok.trace.log"); got != want {
		t.Fatalf("TracePath = %q, want %q", got, want)
	}
}

func TestOpenRunTraceWritesAndSharesOneFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	trace, err := OpenRunTrace(dir, "run-abc", zapcore.InfoLevel)
	if err != nil {
		t.Fatalf("OpenRunTrace: %v", err)
	}
	if trace.Path() != filepath.Join(dir, "run-abc.trace.log") {
		t.Fatalf("unexpected path: %q", trace.Path())
	}

	// Two agents, each with its own fresh logger instance over the same file.
	a := trace.Logger(zap.String("agent", "recon"))
	b := trace.Logger(zap.String("agent", "exploit"))
	a.Info("recon line")
	b.Info("exploit line")
	if err := trace.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	data, err := os.ReadFile(trace.Path())
	if err != nil {
		t.Fatalf("read trace: %v", err)
	}
	out := string(data)
	if !strings.Contains(out, "recon line") || !strings.Contains(out, "exploit line") {
		t.Fatalf("trace missing a line: %q", out)
	}
	if !strings.Contains(out, `"agent":"recon"`) || !strings.Contains(out, `"agent":"exploit"`) {
		t.Fatalf("per-agent fields not bound to each line: %q", out)
	}

	// The trace file is private to the operator.
	if info, err := os.Stat(trace.Path()); err == nil && info.Mode().Perm() != 0o600 {
		t.Fatalf("trace file mode = %v, want 0600", info.Mode().Perm())
	}
}

func TestRunTraceTeeWritesToPrimaryAndTrace(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	primaryPath := filepath.Join(dir, "primary.log")
	primary := New("info", primaryPath, DiagnosticOptions{Disabled: true})

	trace, err := OpenRunTrace(dir, "run-tee", zapcore.InfoLevel)
	if err != nil {
		t.Fatalf("OpenRunTrace: %v", err)
	}
	tee := trace.TeeWith(primary.Logger, zap.String("run", "run-tee"))
	tee.Info("shared line")
	if err := trace.Close(); err != nil {
		t.Fatalf("trace close: %v", err)
	}
	if err := primary.Close(); err != nil {
		t.Fatalf("primary close: %v", err)
	}

	traceData, err := os.ReadFile(trace.Path())
	if err != nil || !strings.Contains(string(traceData), "shared line") {
		t.Fatalf("trace did not receive the line: %q, %v", traceData, err)
	}
	primaryData, err := os.ReadFile(primaryPath)
	if err != nil || !strings.Contains(string(primaryData), "shared line") {
		t.Fatalf("primary log did not receive the line: %q, %v", primaryData, err)
	}
}

func TestRunTraceFollowsRotation(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	trace, err := OpenRunTrace(dir, "run-rot", zapcore.InfoLevel)
	if err != nil {
		t.Fatalf("OpenRunTrace: %v", err)
	}
	defer trace.Close()

	logger := trace.Logger()
	logger.Info("before")
	if err := os.Rename(trace.Path(), trace.Path()+".1"); err != nil {
		t.Fatalf("rename: %v", err)
	}
	logger.Info("after")

	rotated, _ := os.ReadFile(trace.Path() + ".1")
	if !strings.Contains(string(rotated), "before") || strings.Contains(string(rotated), "after") {
		t.Fatalf("rotated file should hold only the pre-rotation line: %q", rotated)
	}
	fresh, err := os.ReadFile(trace.Path())
	if err != nil || !strings.Contains(string(fresh), "after") {
		t.Fatalf("trace did not follow rotation at the canonical path: %q, %v", fresh, err)
	}
}

func TestRunTraceConcurrentAgentsDoNotInterleave(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	trace, err := OpenRunTrace(dir, "run-conc", zapcore.InfoLevel)
	if err != nil {
		t.Fatalf("OpenRunTrace: %v", err)
	}

	const agents, perAgent = 12, 40
	var wg sync.WaitGroup
	for g := 0; g < agents; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			l := trace.Logger(zap.String("agent", fmt.Sprintf("a%02d", g)))
			for i := 0; i < perAgent; i++ {
				l.Info(fmt.Sprintf("line-%03d", i))
			}
		}(g)
	}
	wg.Wait()
	if err := trace.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	data, err := os.ReadFile(trace.Path())
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(lines) != agents*perAgent {
		t.Fatalf("got %d lines, want %d", len(lines), agents*perAgent)
	}
	for _, line := range lines {
		if !strings.HasPrefix(line, "{") || !strings.HasSuffix(line, "}") {
			t.Fatalf("torn or interleaved JSON line: %q", line)
		}
	}
}

func TestRunTraceNilAndIdempotentClose(t *testing.T) {
	t.Parallel()
	var trace *RunTrace
	if trace.Path() != "" {
		t.Fatal("nil trace path must be empty")
	}
	if trace.Logger() == nil {
		t.Fatal("nil trace logger must be a usable nop logger")
	}
	if err := trace.Close(); err != nil {
		t.Fatalf("nil close: %v", err)
	}

	dir := t.TempDir()
	real, err := OpenRunTrace(dir, "run-close", zapcore.InfoLevel)
	if err != nil {
		t.Fatalf("OpenRunTrace: %v", err)
	}
	if err := real.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if err := real.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
}
