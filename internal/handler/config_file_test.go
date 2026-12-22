package handler

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestWriteConfigFileIsAtomicAndOwnerOnly(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte("old: value\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writeConfigFile(path, []byte("new: value\n")); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "new: value\n" {
		t.Fatalf("content = %q", data)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != configFilePerm {
		t.Fatalf("permissions = %o, want %o", info.Mode().Perm(), configFilePerm)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "config.yaml" {
		t.Fatalf("unexpected temporary files left behind: %v", entries)
	}
}

func TestWriteConfigFileResolvesSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real.yaml")
	link := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(target, []byte("old: value\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if err := writeConfigFile(link, []byte("new: value\n")); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(link)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		t.Fatal("config symlink was replaced instead of updated")
	}
	data, err := os.ReadFile(target)
	if err != nil || string(data) != "new: value\n" {
		t.Fatalf("target content = %q err=%v", data, err)
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(target); err != nil || info.Mode().Perm() != configFilePerm {
			t.Fatalf("target permissions = %v err=%v", info, err)
		}
	}
}

func TestBackupConfigFileIsOwnerOnly(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := backupConfigFile(path, []byte("previous: value\n")); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path + ".backup")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "previous: value") {
		t.Fatalf("backup content = %q", data)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path + ".backup")
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != configFilePerm {
			t.Fatalf("backup permissions = %o, want %o", info.Mode().Perm(), configFilePerm)
		}
	}
}
