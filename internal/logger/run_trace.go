package logger

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

// RunTrace is a path-addressed, per-run trace sink shared by every agent that
// participates in one run.
//
// A run's agents run concurrently and are otherwise indistinguishable in a
// single process-wide log. RunTrace gives a run one file — named after its run
// id inside a trace directory — that all of its agents append to, and hands out
// a fresh child logger per agent execution (zap loggers are immutable, so no
// agent can mutate another's fields). Every write goes through the
// rotation-following writer, so a logrotate rename does not strand later lines
// on a renamed inode: the trace survives external rotation exactly like the
// primary log.
type RunTrace struct {
	writer *reopenWriter
	core   zapcore.Core
	path   string
}

// TracePath returns the on-disk path of a run's trace file inside dir. It
// validates runID so a run identifier can never select a file outside dir: a run
// id must be non-empty and contain only letters, digits, '-', '_' or '.', and may
// not be "." or "..".
func TracePath(dir, runID string) (string, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return "", fmt.Errorf("logger: empty run trace directory")
	}
	id := strings.TrimSpace(runID)
	if id == "" {
		return "", fmt.Errorf("logger: empty run id")
	}
	if !safeRunID(id) {
		return "", fmt.Errorf("logger: run id %q is not a safe file name", runID)
	}
	return filepath.Join(dir, id+".trace.log"), nil
}

func safeRunID(id string) bool {
	if id == "." || id == ".." {
		return false
	}
	for _, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
		default:
			return false
		}
	}
	return true
}

// OpenRunTrace creates dir if needed and opens (or appends to) the run's trace
// file through the rotation-following writer. The file is created 0o600 because
// a trace can carry target-influenced text.
func OpenRunTrace(dir, runID string, level zapcore.Level) (*RunTrace, error) {
	path, err := TracePath(dir, runID)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, fmt.Errorf("logger: create run trace directory: %w", err)
	}
	writer, err := newReopenWriter(path, 0o600)
	if err != nil {
		return nil, fmt.Errorf("logger: open run trace %q: %w", path, err)
	}
	encCfg := zap.NewProductionEncoderConfig()
	encCfg.TimeKey = "timestamp"
	encCfg.EncodeTime = zapcore.ISO8601TimeEncoder
	core := zapcore.NewCore(zapcore.NewJSONEncoder(encCfg), zapcore.AddSync(writer), level)
	return &RunTrace{writer: writer, core: core, path: path}, nil
}

// Path is the on-disk location shared by every agent in the run.
func (t *RunTrace) Path() string {
	if t == nil {
		return ""
	}
	return t.path
}

// Logger returns a fresh logger instance writing only to this run's trace file,
// tagged with fields. Each call yields an independent instance, so one agent's
// fields never leak into another's lines.
func (t *RunTrace) Logger(fields ...zap.Field) *zap.Logger {
	if t == nil {
		return zap.NewNop()
	}
	l := zap.New(t.core, zap.AddCaller())
	if len(fields) > 0 {
		l = l.With(fields...)
	}
	return l
}

// TeeWith returns a fresh logger that writes to both base (the process primary
// log) and this run's trace file, tagged with fields. A nil base yields a
// trace-only logger. This keeps the primary log complete while adding a durable
// per-run trace.
func (t *RunTrace) TeeWith(base *zap.Logger, fields ...zap.Field) *zap.Logger {
	if t == nil {
		return base
	}
	var l *zap.Logger
	if base == nil {
		l = zap.New(t.core, zap.AddCaller())
	} else {
		l = zap.New(zapcore.NewTee(base.Core(), t.core), zap.AddCaller(), zap.AddStacktrace(zapcore.ErrorLevel))
	}
	if len(fields) > 0 {
		l = l.With(fields...)
	}
	return l
}

// Close flushes and closes the trace file. It is idempotent.
func (t *RunTrace) Close() error {
	if t == nil || t.writer == nil {
		return nil
	}
	return t.writer.Close()
}
