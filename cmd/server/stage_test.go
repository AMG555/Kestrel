package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kestrel/internal/config"
	"kestrel/internal/project"
)

func stageTestConfig(root string) *config.Config {
	cfg := &config.Config{}
	cfg.Agent.WorkspaceRootDir = root
	return cfg
}

func TestRunStageCommandStagesAndLists(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "ws")
	src := filepath.Join(dir, "rockyou.txt")
	if err := os.WriteFile(src, []byte("password\n"), 0o644); err != nil {
		t.Fatalf("write source: %v", err)
	}
	cfg := stageTestConfig(root)

	var out bytes.Buffer
	if err := runStageCommand(&out, stageCommandOptions{Files: []string{src}, Project: "p1", JSON: true}, cfg); err != nil {
		t.Fatalf("stage: %v", err)
	}
	var staged []project.StagedFile
	if err := json.Unmarshal(out.Bytes(), &staged); err != nil {
		t.Fatalf("stage JSON: %v\n%s", err, out.String())
	}
	if len(staged) != 1 || staged[0].Relative != "rockyou.txt" {
		t.Fatalf("staged = %+v", staged)
	}
	wantDest := filepath.Join(root, "projects", "p1", "rockyou.txt")
	if staged[0].Destination != wantDest {
		t.Fatalf("destination = %q, want %q", staged[0].Destination, wantDest)
	}

	out.Reset()
	if err := runStageCommand(&out, stageCommandOptions{Project: "p1", List: true}, cfg); err != nil {
		t.Fatalf("list: %v", err)
	}
	if !strings.Contains(out.String(), "rockyou.txt") || !strings.Contains(out.String(), staged[0].SHA256) {
		t.Fatalf("list output: %s", out.String())
	}
}

func TestRunStageCommandUsageErrors(t *testing.T) {
	cfg := stageTestConfig(filepath.Join(t.TempDir(), "ws"))
	var out bytes.Buffer

	// No files and no list.
	if err := runStageCommand(&out, stageCommandOptions{}, cfg); err == nil {
		t.Fatal("expected a usage error with no files")
	}
	// -as with multiple files.
	err := runStageCommand(&out, stageCommandOptions{Files: []string{"a", "b"}, As: "x"}, cfg)
	if err == nil {
		t.Fatal("expected a usage error for -as with multiple files")
	}
	if !strings.Contains(err.Error(), "-as") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestRunStageCommandRefusesEscapeAndCredentials(t *testing.T) {
	dir := t.TempDir()
	cfg := stageTestConfig(filepath.Join(dir, "ws"))
	src := filepath.Join(dir, "kestrel_deploy_key")
	if err := os.WriteFile(src, []byte("PRIVATE KEY"), 0o644); err != nil {
		t.Fatalf("write source: %v", err)
	}
	var out bytes.Buffer

	// The default credential guard denies the deploy-key name.
	if err := runStageCommand(&out, stageCommandOptions{Files: []string{src}, Project: "p1"}, cfg); err == nil {
		t.Fatal("expected the credential path guard to refuse the deploy key")
	}

	// Escaping the workspace is refused even for an innocuous file.
	plain := filepath.Join(dir, "notes.txt")
	if err := os.WriteFile(plain, []byte("hi"), 0o644); err != nil {
		t.Fatalf("write notes: %v", err)
	}
	if err := runStageCommand(&out, stageCommandOptions{Files: []string{plain}, Project: "p1", As: "../escape.txt"}, cfg); err == nil {
		t.Fatal("expected an escape to be refused")
	}
}
