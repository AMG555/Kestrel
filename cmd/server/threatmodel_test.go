package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kestrel/internal/clierr"
	"kestrel/internal/config"
	"kestrel/internal/database"
	"kestrel/internal/threatmodel"

	"go.uber.org/zap"
)

func threatModelTestConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg := &config.Config{}
	cfg.Database.Path = filepath.Join(t.TempDir(), "threatmodel-cli.db")
	return cfg
}

func writeThreatModelFile(t *testing.T, model map[string]interface{}) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "model.json")
	data, err := json.Marshal(model)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRunThreatModelSetShowListDelete(t *testing.T) {
	cfg := threatModelTestConfig(t)
	file := writeThreatModelFile(t, map[string]interface{}{
		"target":  "https://app.example.test/login",
		"summary": "Customer portal",
		"assets":  []string{"api", "web"},
		"threats": []map[string]interface{}{
			{"title": "Weak TLS", "likelihood": "high", "impact": "medium"},
		},
	})

	var out bytes.Buffer
	if err := runThreatModelCommand(&out, threatModelCommandOptions{
		Action: "set", ProjectID: "proj-1", File: file,
	}, cfg); err != nil {
		t.Fatalf("set: %v", err)
	}
	if !strings.Contains(out.String(), "Saved threat model") {
		t.Fatalf("unexpected set output: %s", out.String())
	}

	// show by a differently-named but same-host target.
	out.Reset()
	if err := runThreatModelCommand(&out, threatModelCommandOptions{
		Action: "show", ProjectID: "proj-1", Target: "http://app.example.test/",
	}, cfg); err != nil {
		t.Fatalf("show: %v", err)
	}
	text := out.String()
	for _, want := range []string{"Customer portal", "Weak TLS", "assets: api; web"} {
		if !strings.Contains(text, want) {
			t.Fatalf("show output missing %q: %s", want, text)
		}
	}

	out.Reset()
	if err := runThreatModelCommand(&out, threatModelCommandOptions{
		Action: "list", ProjectID: "proj-1",
	}, cfg); err != nil {
		t.Fatalf("list: %v", err)
	}
	if !strings.Contains(out.String(), "app.example.test") {
		t.Fatalf("list output missing the model: %s", out.String())
	}

	out.Reset()
	if err := runThreatModelCommand(&out, threatModelCommandOptions{
		Action: "delete", ProjectID: "proj-1", Target: "app.example.test",
	}, cfg); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if !strings.Contains(out.String(), "Deleted") {
		t.Fatalf("unexpected delete output: %s", out.String())
	}
}

func TestRunThreatModelVersionBumpsOnResave(t *testing.T) {
	cfg := threatModelTestConfig(t)
	file := writeThreatModelFile(t, map[string]interface{}{"target": "app.example.test", "summary": "v1"})

	if err := runThreatModelCommand(&bytes.Buffer{}, threatModelCommandOptions{Action: "set", ProjectID: "p", File: file}, cfg); err != nil {
		t.Fatal(err)
	}
	file2 := writeThreatModelFile(t, map[string]interface{}{"target": "app.example.test", "summary": "v2"})
	var out bytes.Buffer
	if err := runThreatModelCommand(&out, threatModelCommandOptions{Action: "set", ProjectID: "p", File: file2, JSON: true}, cfg); err != nil {
		t.Fatal(err)
	}
	var saved threatmodel.Model
	if err := json.Unmarshal(out.Bytes(), &saved); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if saved.Version != 2 || saved.Summary != "v2" {
		t.Fatalf("re-save = %+v", saved)
	}
}

func TestRunThreatModelErrors(t *testing.T) {
	cfg := threatModelTestConfig(t)
	var out bytes.Buffer

	// Missing project is a usage error.
	if err := runThreatModelCommand(&out, threatModelCommandOptions{Action: "list"}, cfg); err == nil || clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("missing project: want usage, got %v", err)
	}
	// Unknown action.
	if err := runThreatModelCommand(&out, threatModelCommandOptions{Action: "frobnicate", ProjectID: "p"}, cfg); err == nil || clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("unknown action: want usage, got %v", err)
	}
	// show without a target.
	if err := runThreatModelCommand(&out, threatModelCommandOptions{Action: "show", ProjectID: "p"}, cfg); err == nil || clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("show without target: want usage, got %v", err)
	}
	// show an unrecorded target.
	if err := runThreatModelCommand(&out, threatModelCommandOptions{Action: "show", ProjectID: "p", Target: "app.example.test"}, cfg); err == nil || clierr.CodeOf(err) != clierr.CodeNotFound {
		t.Fatalf("show missing: want not_found, got %v", err)
	}
	// delete an unrecorded target.
	if err := runThreatModelCommand(&out, threatModelCommandOptions{Action: "delete", ProjectID: "p", Target: "app.example.test"}, cfg); err == nil || clierr.CodeOf(err) != clierr.CodeNotFound {
		t.Fatalf("delete missing: want not_found, got %v", err)
	}
	// A malformed model file is a usage error.
	bad := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(bad, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runThreatModelCommand(&out, threatModelCommandOptions{Action: "set", ProjectID: "p", File: bad}, cfg); err == nil || clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("bad file: want usage, got %v", err)
	}
}

func TestRunThreatModelJSONListIsEmptyArray(t *testing.T) {
	cfg := threatModelTestConfig(t)
	db, err := database.NewDB(cfg.Database.Path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	db.Close()

	var out bytes.Buffer
	if err := runThreatModelCommand(&out, threatModelCommandOptions{Action: "list", ProjectID: "p", JSON: true}, cfg); err != nil {
		t.Fatalf("list json: %v", err)
	}
	if strings.TrimSpace(out.String()) != "[]" {
		t.Fatalf("empty JSON list should be [], got %q", out.String())
	}
}
