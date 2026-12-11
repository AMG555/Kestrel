package multiagent

import (
	"strings"

	"kestrel/internal/config"
	klogger "kestrel/internal/logger"

	"go.uber.org/zap"
)

// openRunTraceLogger gives a run its own path-addressed trace sink when
// log.run_trace_dir is configured. The returned logger tees every line to both
// the process primary log and the run's own trace file (a fresh instance, so a
// per-agent child never mutates another's), together with a close func.
//
// A trace that cannot be opened is a warning, never a run failure: logging must
// not take an engagement down, so this fails open to the primary logger.
func openRunTraceLogger(appCfg *config.Config, runID string, base *zap.Logger) (traceLogger *zap.Logger, closeFn func()) {
	noop := func() {}
	if appCfg == nil {
		return nil, noop
	}
	dir := strings.TrimSpace(appCfg.Log.RunTraceDir)
	if dir == "" {
		return nil, noop
	}
	trace, err := klogger.OpenRunTrace(dir, runID, klogger.ParseLevel(appCfg.Log.Level))
	if err != nil {
		if base != nil {
			base.Warn("failed to open per-run trace log; continuing without it", zap.Error(err))
		}
		return nil, noop
	}
	return trace.TeeWith(base, zap.String("run", runID)), func() { _ = trace.Close() }
}
