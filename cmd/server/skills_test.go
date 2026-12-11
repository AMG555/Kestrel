package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kestrel/internal/coderskill"
)

func TestSkillsListAndPrint(t *testing.T) {
	var buf bytes.Buffer
	if err := runSkillsCommand(&buf, skillsCommandOptions{Action: "list"}); err != nil {
		t.Fatalf("list: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "kestrel-ci") || !strings.Contains(out, "kestrel-triage") {
		t.Fatalf("list output is missing packs:\n%s", out)
	}

	buf.Reset()
	if err := runSkillsCommand(&buf, skillsCommandOptions{Action: "list", JSON: true}); err != nil {
		t.Fatalf("list json: %v", err)
	}
	var payload struct {
		Skills []struct {
			Name        string `json:"name"`
			Description string `json:"description"`
		} `json:"skills"`
	}
	if err := json.Unmarshal(buf.Bytes(), &payload); err != nil {
		t.Fatalf("list json decode: %v", err)
	}
	if len(payload.Skills) != len(coderskill.Packs()) {
		t.Fatalf("json skills = %d, want %d", len(payload.Skills), len(coderskill.Packs()))
	}

	buf.Reset()
	if err := runSkillsCommand(&buf, skillsCommandOptions{Action: "print", Names: []string{"kestrel-cli"}}); err != nil {
		t.Fatalf("print: %v", err)
	}
	p, ok := coderskill.Lookup("kestrel-cli")
	if !ok {
		t.Fatal("kestrel-cli pack missing")
	}
	if buf.String() != string(p.Content) {
		t.Fatal("print output does not match the pack bytes")
	}
}

func TestSkillsInstall(t *testing.T) {
	root := t.TempDir()
	install := skillsCommandOptions{Action: "install", Names: []string{"kestrel-ci"}, Path: root}

	var buf bytes.Buffer
	if err := runSkillsCommand(&buf, install); err != nil {
		t.Fatalf("install: %v", err)
	}
	dest := filepath.Join(root, "kestrel-ci", "SKILL.md")
	if _, err := os.Stat(dest); err != nil {
		t.Fatalf("install did not write %s: %v", dest, err)
	}
	if !strings.Contains(buf.String(), "installed: kestrel-ci") {
		t.Fatalf("install output: %s", buf.String())
	}

	buf.Reset()
	if err := runSkillsCommand(&buf, install); err != nil {
		t.Fatalf("re-install: %v", err)
	}
	if !strings.Contains(buf.String(), "already installed") {
		t.Fatalf("re-install must be a no-op:\n%s", buf.String())
	}

	buf.Reset()
	jsonOpts := skillsCommandOptions{Action: "install", Names: []string{"kestrel-cli"}, Path: root, JSON: true}
	if err := runSkillsCommand(&buf, jsonOpts); err != nil {
		t.Fatalf("install json: %v", err)
	}
	var payload struct {
		Root      string `json:"root"`
		Installed []struct {
			Name    string `json:"name"`
			Path    string `json:"path"`
			Changed bool   `json:"changed"`
		} `json:"installed"`
	}
	if err := json.Unmarshal(buf.Bytes(), &payload); err != nil {
		t.Fatalf("install json decode: %v", err)
	}
	if len(payload.Installed) != 1 || payload.Installed[0].Name != "kestrel-cli" || !payload.Installed[0].Changed {
		t.Fatalf("install json payload: %#v", payload)
	}
}

func TestSkillsUnknownActionAndPack(t *testing.T) {
	var buf bytes.Buffer
	if err := runSkillsCommand(&buf, skillsCommandOptions{Action: "frobnicate"}); err == nil {
		t.Fatal("an unknown action must error")
	}
	if err := runSkillsCommand(&buf, skillsCommandOptions{Action: "print", Names: []string{"nope"}}); err == nil {
		t.Fatal("an unknown pack must error")
	}
}
