package logger

import (
	"os"
	"sync"
)

// reopenWriter is a zapcore.WriteSyncer that keeps its output at a fixed path
// across external log rotation.
//
// A plain *os.File handed to zap holds one descriptor for the life of the
// process: when an operator or a tool such as logrotate renames the log file,
// every later write keeps appending to the now-renamed inode and the canonical
// path receives nothing. reopenWriter re-checks, immediately before each write,
// whether the path still resolves to the file it holds open; if the file was
// renamed away, deleted or replaced, it reopens the path so writes continue at
// the canonical location — no signal handler required.
//
// Every check, reopen, write and sync runs under one mutex, so concurrent
// writers to the same path never interleave a rotation check with a write. A
// write that races a rotation (the file is removed between the check and the
// write) is reopened once and retried rather than dropped.
type reopenWriter struct {
	mu   sync.Mutex
	path string
	mode os.FileMode
	file *os.File
}

// newReopenWriter opens path eagerly so a bad path is reported at start-up,
// matching the previous behaviour of falling back when the log file cannot be
// opened. The returned writer follows the path across later rotation.
func newReopenWriter(path string, mode os.FileMode) (*reopenWriter, error) {
	w := &reopenWriter{path: path, mode: mode}
	if err := w.reopenLocked(); err != nil {
		return nil, err
	}
	return w, nil
}

// Write appends p to the file currently at the writer's path, reopening it first
// if it was rotated, deleted or replaced.
func (w *reopenWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.ensureCurrentLocked()
	if w.file == nil {
		// The reopen attempt failed (e.g. the directory is gone); surface the
		// error rather than silently dropping the line.
		return 0, os.ErrClosed
	}
	n, err := w.file.Write(p)
	if err != nil {
		// A racing rotation can remove the file between the check and the
		// write; reopen once and retry so the line is not lost.
		if reopenErr := w.reopenLocked(); reopenErr == nil {
			return w.file.Write(p)
		}
	}
	return n, err
}

// Sync flushes the open file. It is a no-op when nothing is open.
func (w *reopenWriter) Sync() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return nil
	}
	return w.file.Sync()
}

// Close syncs and closes the open file. It is idempotent.
func (w *reopenWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return nil
	}
	writeErr := w.file.Sync()
	closeErr := w.file.Close()
	w.file = nil
	if writeErr != nil {
		return writeErr
	}
	return closeErr
}

// ensureCurrentLocked reopens the file when the path no longer resolves to the
// held descriptor (rotation, deletion or replacement). It keeps the current
// descriptor on any other outcome; callers hold w.mu.
func (w *reopenWriter) ensureCurrentLocked() {
	if w.file == nil {
		_ = w.reopenLocked()
		return
	}
	pathInfo, err := os.Stat(w.path)
	if err != nil {
		_ = w.reopenLocked()
		return
	}
	fileInfo, err := w.file.Stat()
	if err != nil {
		_ = w.reopenLocked()
		return
	}
	if !os.SameFile(pathInfo, fileInfo) {
		_ = w.reopenLocked()
	}
}

// reopenLocked closes any held descriptor and opens a fresh one at the path.
// Callers hold w.mu.
func (w *reopenWriter) reopenLocked() error {
	if w.file != nil {
		_ = w.file.Close()
		w.file = nil
	}
	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, w.mode)
	if err != nil {
		return err
	}
	w.file = f
	return nil
}
