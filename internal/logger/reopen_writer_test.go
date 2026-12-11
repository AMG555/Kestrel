package logger

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestReopenWriterFollowsRotation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "kestrel.log")
	w, err := newReopenWriter(path, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()

	if _, err := w.Write([]byte("before\n")); err != nil {
		t.Fatal(err)
	}
	// Simulate logrotate: rename the live file, then a later write must land in
	// a fresh file at the canonical path rather than the renamed inode.
	rotated := path + ".1"
	if err := os.Rename(path, rotated); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("after\n")); err != nil {
		t.Fatal(err)
	}

	assertFileEquals(t, rotated, "before\n")
	assertFileEquals(t, path, "after\n")
}

func TestReopenWriterRecreatesDeletedFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "kestrel.log")
	w, err := newReopenWriter(path, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()

	if _, err := w.Write([]byte("first\n")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("second\n")); err != nil {
		t.Fatal(err)
	}
	assertFileEquals(t, path, "second\n")
}

func TestReopenWriterFollowsReplacement(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "kestrel.log")
	w, err := newReopenWriter(path, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()

	if _, err := w.Write([]byte("old\n")); err != nil {
		t.Fatal(err)
	}
	// A copytruncate-style rotation that replaces the path with a new inode
	// (rather than renaming the old file away) must also be followed.
	if err := os.Rename(path, path+".bak"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("new-file\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("appended\n")); err != nil {
		t.Fatal(err)
	}
	assertFileEquals(t, path, "new-file\nappended\n")
}

func TestReopenWriterConcurrentWritesNeverInterleave(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "kestrel.log")
	w, err := newReopenWriter(path, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()

	const writers, perWriter = 16, 50
	var wg sync.WaitGroup
	for g := 0; g < writers; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < perWriter; i++ {
				line := fmt.Sprintf("g%02d-%03d\n", g, i)
				if _, err := w.Write([]byte(line)); err != nil {
					t.Errorf("write: %v", err)
					return
				}
			}
		}(g)
	}
	wg.Wait()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(lines) != writers*perWriter {
		t.Fatalf("got %d lines, want %d", len(lines), writers*perWriter)
	}
	seen := make(map[string]bool, writers*perWriter)
	for _, line := range lines {
		// Every line must be exactly one writer's intact record: an interleaved
		// or torn write would show up as a short/malformed line here.
		if len(line) != len("g00-000") || line[0] != 'g' || line[3] != '-' {
			t.Fatalf("torn or interleaved line: %q", line)
		}
		if seen[line] {
			t.Fatalf("duplicate line: %q", line)
		}
		seen[line] = true
	}
}

func TestReopenWriterSyncAndIdempotentClose(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kestrel.log")
	w, err := newReopenWriter(path, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("x\n")); err != nil {
		t.Fatal(err)
	}
	if err := w.Sync(); err != nil {
		t.Fatalf("sync: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
}

func TestNewReopenWriterReportsUnopenablePath(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := newReopenWriter(filepath.Join(blocker, "kestrel.log"), 0600); err == nil {
		t.Fatal("expected an error opening a path under a regular file")
	}
}

func TestLoggerFollowsRotation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "kestrel.log")
	log := New("info", path, DiagnosticOptions{Disabled: true})
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	log.Info("after rotation")
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(data), "after rotation") {
		t.Fatalf("log did not follow rotation at the canonical path: %q, %v", data, err)
	}
	if rotated, _ := os.ReadFile(path + ".1"); strings.Contains(string(rotated), "after rotation") {
		t.Fatalf("log wrote to the rotated file: %q", rotated)
	}
}

func assertFileEquals(t *testing.T, path, want string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if string(data) != want {
		t.Fatalf("%s = %q, want %q", filepath.Base(path), data, want)
	}
}
