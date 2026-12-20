package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kestrel/internal/autofix"
)

func TestAutofixConfigDefaultsOffAndOptsIn(t *testing.T) {
	var zero AutofixConfig
	if zero.Enabled {
		t.Fatal("autofix must default off")
	}
	if got := zero.EffectiveCommandTimeoutSeconds(); got != 60 {
		t.Fatalf("default timeout = %d, want 60", got)
	}
	if got := zero.EffectiveMaxFiles(); got != 5 {
		t.Fatalf("default max files = %d, want 5", got)
	}
	if got := zero.EffectiveMaxPatchBytes(); got != 256<<10 {
		t.Fatalf("default max patch bytes = %d, want 262144", got)
	}

	example, err := Load(filepath.Join("..", "..", "config.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if example.Autofix.Enabled {
		t.Fatal("config.example.yaml must ship autofix disabled")
	}
	if len(example.Autofix.TestCommands) != 0 {
		t.Fatalf("example test_commands should be empty: %v", example.Autofix.TestCommands)
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	content := "server:\n  host: 127.0.0.1\n  port: 8080\nautofix:\n  enabled: true\n  root: src\n  test_commands:\n    - go test ./...\n    - go test ./...\n  command_timeout_seconds: 9999\n  max_files: 9999\n  max_patch_bytes: 99999999\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.Autofix.Enabled {
		t.Fatalf("explicit autofix config not loaded: %+v", loaded.Autofix)
	}
	if want := filepath.Join(dir, "src"); loaded.Autofix.Root != want {
		t.Fatalf("relative autofix.root = %q, want %q", loaded.Autofix.Root, want)
	}
	if len(loaded.Autofix.TestCommands) != 1 || loaded.Autofix.TestCommands[0] != "go test ./..." {
		t.Fatalf("test_commands not trimmed/deduped: %v", loaded.Autofix.TestCommands)
	}
	if got := loaded.Autofix.EffectiveCommandTimeoutSeconds(); got != autofix.MaxCommandTimeoutSeconds {
		t.Fatalf("clamped timeout = %d, want %d", got, autofix.MaxCommandTimeoutSeconds)
	}
	if got := loaded.Autofix.EffectiveMaxFiles(); got != autofix.MaxFilesHard {
		t.Fatalf("clamped max files = %d, want %d", got, autofix.MaxFilesHard)
	}
	if got := loaded.Autofix.EffectiveMaxPatchBytes(); got != autofix.MaxPatchBytesHard {
		t.Fatalf("clamped max patch bytes = %d, want %d", got, autofix.MaxPatchBytesHard)
	}
	var tiny AutofixConfig
	tiny.CommandTimeoutSeconds = 1
	tiny.MaxFiles = 1
	tiny.MaxPatchBytes = 1
	if got := tiny.EffectiveCommandTimeoutSeconds(); got != 1 {
		t.Fatalf("low timeout = %d, want 1", got)
	}
	if got := tiny.EffectiveMaxFiles(); got != 1 {
		t.Fatalf("low max files = %d, want 1", got)
	}
	if got := tiny.EffectiveMaxPatchBytes(); got != 1024 {
		t.Fatalf("low max patch bytes = %d, want 1024 floor", got)
	}

	absRoot := filepath.Join(dir, "abs")
	absPath := filepath.Join(dir, "abs.yaml")
	if err := os.WriteFile(absPath, []byte("server:\n  host: 127.0.0.1\n  port: 8080\nautofix:\n  enabled: true\n  root: "+absRoot+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	absLoaded, err := Load(absPath)
	if err != nil {
		t.Fatal(err)
	}
	if absLoaded.Autofix.Root != absRoot {
		t.Fatalf("absolute autofix.root rewritten: %q", absLoaded.Autofix.Root)
	}
}

func TestAutofixConfigRejectsInvalidValues(t *testing.T) {
	dir := t.TempDir()
	cases := map[string]string{
		"empty command":    "test_commands:\n    - \"   \"\n",
		"multiline":        "test_commands:\n    - \"go test\\nrm -rf /\"\n",
		"negative timeout": "command_timeout_seconds: -1\n",
		"negative files":   "max_files: -2\n",
		"negative bytes":   "max_patch_bytes: -1\n",
	}
	tooMany := "test_commands:\n"
	for i := 0; i < autofix.MaxTestCommands+1; i++ {
		tooMany += "    - true\n"
	}
	cases["too many commands"] = tooMany
	for name, body := range cases {
		path := filepath.Join(dir, strings.ReplaceAll(name, " ", "_")+".yaml")
		content := "server:\n  host: 127.0.0.1\n  port: 8080\nautofix:\n  enabled: true\n  root: src\n  " + body
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil {
			t.Errorf("%s: invalid autofix config accepted", name)
		}
	}
}
