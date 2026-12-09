// Package atomicfile writes deliverable files atomically.
//
// Content is streamed to a temporary file in the destination directory, fsync'd,
// then renamed over the target. A crash, a killed process, or a concurrent
// reader therefore never observes a half-written artifact: the destination is
// either the previous complete file or the new complete file. This makes
// exported reports, SARIF files, audit checkpoints and similar deliverables safe
// to publish.
package atomicfile

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// WriteFile writes data to path atomically with the given permission bits. A
// zero perm defaults to 0644. Parent directories are created as needed.
func WriteFile(path string, data []byte, perm os.FileMode) error {
	return WriteFunc(path, perm, func(w io.Writer) error {
		_, err := w.Write(data)
		return err
	})
}

// WriteFunc streams content produced by fn into path atomically. If fn returns
// an error the destination is left untouched and the temporary file is removed.
func WriteFunc(path string, perm os.FileMode, fn func(w io.Writer) error) (err error) {
	if path == "" {
		return fmt.Errorf("atomicfile: empty path")
	}
	if fn == nil {
		return fmt.Errorf("atomicfile: nil writer func")
	}
	if perm == 0 {
		perm = 0o644
	}

	dir := filepath.Dir(path)
	if dir == "" {
		dir = "."
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("atomicfile: create dir %q: %w", dir, err)
	}

	// Refuse to publish onto a symlink. Renaming over a symlink replaces the
	// link rather than its target, so an attacker who can plant a link could
	// redirect (or silently orphan) a deliverable. A regular file or a
	// not-yet-existing path is fine.
	if info, lerr := os.Lstat(path); lerr == nil && info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("atomicfile: refusing to write %q: destination is a symlink", path)
	}

	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("atomicfile: create temp file: %w", err)
	}
	tmpName := tmp.Name()

	// Remove the temporary file on any failure path so a failed write never
	// leaves debris behind.
	defer func() {
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()

	if err = fn(tmp); err != nil {
		return fmt.Errorf("atomicfile: write: %w", err)
	}
	if err = tmp.Sync(); err != nil {
		return fmt.Errorf("atomicfile: sync: %w", err)
	}
	if err = tmp.Chmod(perm); err != nil {
		return fmt.Errorf("atomicfile: chmod: %w", err)
	}
	if err = tmp.Close(); err != nil {
		return fmt.Errorf("atomicfile: close: %w", err)
	}
	if err = os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("atomicfile: rename into place: %w", err)
	}

	// Best-effort directory fsync so the rename itself is durable. Not all
	// platforms/filesystems support this; failure is not fatal.
	syncDir(dir)
	return nil
}

// syncDir flushes directory metadata (the rename) to disk, best-effort.
func syncDir(dir string) {
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = d.Sync()
	_ = d.Close()
}
