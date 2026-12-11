package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"kestrel/internal/clierr"
	"kestrel/internal/config"
	"kestrel/internal/database"
	"kestrel/internal/playbook"

	"go.uber.org/zap"
)

func TestRunPlaybookListAndShow(t *testing.T) {
	var out bytes.Buffer
	if err := runPlaybookCommand(&out, playbookCommandOptions{Action: "list"}, nil); err != nil {
		t.Fatalf("list: %v", err)
	}
	text := out.String()
	if !strings.Contains(text, "quick-recon") || !strings.Contains(text, "web-assessment") {
		t.Fatalf("list missing presets: %s", text)
	}

	out.Reset()
	if err := runPlaybookCommand(&out, playbookCommandOptions{Action: "show", Name: "quick-recon"}, nil); err != nil {
		t.Fatalf("show: %v", err)
	}
	if !strings.Contains(out.String(), `"type": "agent"`) {
		t.Fatalf("show did not print the graph: %s", out.String())
	}
}

func TestRunPlaybookDryRun(t *testing.T) {
	var out bytes.Buffer
	if err := runPlaybookCommand(&out, playbookCommandOptions{Action: "dry-run", Name: "regression-retest"}, nil); err != nil {
		t.Fatalf("dry-run: %v", err)
	}
	if !strings.Contains(out.String(), "executed") {
		t.Fatalf("unexpected dry-run output: %s", out.String())
	}
}

func TestRunPlaybookInstallIsIdempotent(t *testing.T) {
	cfg := &config.Config{}
	cfg.Database.Path = filepath.Join(t.TempDir(), "playbooks.db")

	var first bytes.Buffer
	if err := runPlaybookCommand(&first, playbookCommandOptions{Action: "install", Name: "quick-recon"}, cfg); err != nil {
		t.Fatalf("install: %v", err)
	}
	if !strings.Contains(first.String(), "Installed playbook") {
		t.Fatalf("first install did not report creating: %s", first.String())
	}

	var second bytes.Buffer
	if err := runPlaybookCommand(&second, playbookCommandOptions{Action: "install", Name: "quick-recon"}, cfg); err != nil {
		t.Fatalf("re-install: %v", err)
	}
	if !strings.Contains(second.String(), "unchanged") {
		t.Fatalf("re-install was not idempotent: %s", second.String())
	}

	db, err := database.NewDB(cfg.Database.Path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	wf, err := db.GetWorkflowDefinition(playbook.ID("quick-recon"))
	if err != nil || wf == nil {
		t.Fatalf("GetWorkflowDefinition: %+v err=%v", wf, err)
	}
	if !wf.Enabled || wf.Name != "Quick Recon" {
		t.Fatalf("installed workflow = %+v", wf)
	}
	if wf.Version != 1 {
		t.Fatalf("idempotent re-install bumped the version: %d", wf.Version)
	}
}

func TestRunPlaybookErrors(t *testing.T) {
	var out bytes.Buffer
	if err := runPlaybookCommand(&out, playbookCommandOptions{Action: "frobnicate"}, nil); err == nil || clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("unknown action: want usage error, got %v", err)
	}
	if err := runPlaybookCommand(&out, playbookCommandOptions{Action: "show", Name: "nope"}, nil); err == nil || clierr.CodeOf(err) != clierr.CodeNotFound {
		t.Fatalf("unknown name: want not_found, got %v", err)
	}
	if err := runPlaybookCommand(&out, playbookCommandOptions{Action: "show"}, nil); err == nil || clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("missing name: want usage error, got %v", err)
	}
}

func TestRunPlaybookListJSON(t *testing.T) {
	var out bytes.Buffer
	if err := runPlaybookCommand(&out, playbookCommandOptions{Action: "list", JSON: true}, nil); err != nil {
		t.Fatalf("list json: %v", err)
	}
	var items []struct {
		Name string `json:"name"`
		ID   string `json:"id"`
	}
	if err := json.Unmarshal(out.Bytes(), &items); err != nil {
		t.Fatalf("decode: %v\n%s", err, out.String())
	}
	if len(items) != len(playbook.Names()) {
		t.Fatalf("listed %d presets, want %d", len(items), len(playbook.Names()))
	}
}
