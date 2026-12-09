package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunMCPCommand_InstallListUninstall(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "nested", "mcp.json")
	opts := mcpCommandOptions{
		Action:     "install",
		Path:       file,
		ServerName: "kestrel",
		ConfigPath: "/etc/kestrel/config.yaml",
	}

	var out bytes.Buffer
	if err := runMCPCommand(&out, opts); err != nil {
		t.Fatalf("install: %v", err)
	}
	if !strings.Contains(out.String(), "installed") {
		t.Fatalf("install output: %s", out.String())
	}

	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatalf("config was not written: %v", err)
	}
	var doc struct {
		MCPServers map[string]struct {
			Command string   `json:"command"`
			Args    []string `json:"args"`
		} `json:"mcpServers"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("invalid JSON written: %v\n%s", err, raw)
	}
	got, ok := doc.MCPServers["kestrel"]
	if !ok {
		t.Fatalf("kestrel server missing: %s", raw)
	}
	if got.Command != defaultMCPStdioCommand {
		t.Fatalf("command = %q", got.Command)
	}
	if len(got.Args) != 2 || got.Args[0] != "-config" || got.Args[1] != "/etc/kestrel/config.yaml" {
		t.Fatalf("args = %v", got.Args)
	}

	// Idempotent re-install.
	out.Reset()
	if err := runMCPCommand(&out, opts); err != nil {
		t.Fatalf("re-install: %v", err)
	}
	if !strings.Contains(out.String(), "already") {
		t.Fatalf("re-install should be a no-op, got: %s", out.String())
	}

	// List reports it wired.
	out.Reset()
	if err := runMCPCommand(&out, mcpCommandOptions{Action: "list", Path: file, ServerName: "kestrel"}); err != nil {
		t.Fatalf("list: %v", err)
	}
	if !strings.Contains(out.String(), "WIRED") {
		t.Fatalf("list should show WIRED, got: %s", out.String())
	}

	// Print emits the entry as JSON.
	out.Reset()
	if err := runMCPCommand(&out, mcpCommandOptions{Action: "print", Path: file, ServerName: "kestrel", ConfigPath: "/etc/kestrel/config.yaml"}); err != nil {
		t.Fatalf("print: %v", err)
	}
	var printed map[string]interface{}
	if err := json.Unmarshal(out.Bytes(), &printed); err != nil {
		t.Fatalf("print output is not JSON: %v\n%s", err, out.String())
	}
	if printed["command"] != defaultMCPStdioCommand {
		t.Fatalf("print command = %v", printed["command"])
	}

	// Uninstall removes it.
	out.Reset()
	if err := runMCPCommand(&out, mcpCommandOptions{Action: "uninstall", Path: file, ServerName: "kestrel"}); err != nil {
		t.Fatalf("uninstall: %v", err)
	}
	if _, err := os.Stat(file); err != nil {
		// The file may remain as an empty object; that is fine, but the server must be gone.
		t.Fatalf("config vanished unexpectedly: %v", err)
	}
	remaining, _ := os.ReadFile(file)
	if strings.Contains(string(remaining), "kestrel") {
		t.Fatalf("server entry survived uninstall: %s", remaining)
	}
}

func TestRunMCPCommand_ConflictAndForce(t *testing.T) {
	file := filepath.Join(t.TempDir(), "mcp.json")
	if err := os.WriteFile(file, []byte(`{"mcpServers":{"kestrel":{"command":"old"}}}`), 0o644); err != nil {
		t.Fatal(err)
	}

	err := runMCPCommand(&bytes.Buffer{}, mcpCommandOptions{Action: "install", Path: file, ServerName: "kestrel", Command: "new"})
	if err == nil {
		t.Fatal("expected a conflict when overwriting an existing entry without -force")
	}

	if err := runMCPCommand(&bytes.Buffer{}, mcpCommandOptions{Action: "install", Path: file, ServerName: "kestrel", Command: "new", Force: true}); err != nil {
		t.Fatalf("forced install: %v", err)
	}
	raw, _ := os.ReadFile(file)
	if !strings.Contains(string(raw), `"new"`) {
		t.Fatalf("forced install did not replace the command: %s", raw)
	}
}

func TestRunMCPCommand_UnknownAction(t *testing.T) {
	if err := runMCPCommand(&bytes.Buffer{}, mcpCommandOptions{Action: "frobnicate"}); err == nil {
		t.Fatal("expected an error for an unknown action")
	}
}

func TestRunMCPCommand_UnknownClient(t *testing.T) {
	err := runMCPCommand(&bytes.Buffer{}, mcpCommandOptions{Action: "install", ClientID: "not-a-client"})
	if err == nil {
		t.Fatal("expected an error for an unknown client")
	}
}
