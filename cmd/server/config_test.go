package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kestrel/internal/clierr"
	"kestrel/internal/configschema"
)

func TestRunConfigSchemaEmitsJSONSchema(t *testing.T) {
	var out bytes.Buffer
	if err := runConfigCommand(&out, configCommandOptions{Action: "schema"}); err != nil {
		t.Fatalf("schema: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("schema output is not JSON: %v", err)
	}
	if doc["$schema"] != configschema.Draft2020 {
		t.Fatalf("$schema = %v, want %s", doc["$schema"], configschema.Draft2020)
	}
	if doc["type"] != "object" {
		t.Fatalf("root type = %v, want object", doc["type"])
	}
}

func TestRunConfigValidateCleanAndDirty(t *testing.T) {
	dir := t.TempDir()
	clean := filepath.Join(dir, "clean.yaml")
	if err := os.WriteFile(clean, []byte("log:\n  level: info\nagent:\n  max_iterations: 10\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := runConfigCommand(&out, configCommandOptions{Action: "validate", ConfigPath: clean}); err != nil {
		t.Fatalf("clean config: %v", err)
	}
	if !strings.Contains(out.String(), "schema-valid") {
		t.Fatalf("clean output: %s", out.String())
	}

	dirty := filepath.Join(dir, "dirty.yaml")
	if err := os.WriteFile(dirty, []byte("log:\n  level: verbose\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	err := runConfigCommand(&out, configCommandOptions{Action: "validate", ConfigPath: dirty})
	if err == nil || clierr.CodeOf(err) != clierr.CodeConfig {
		t.Fatalf("dirty config: want %s, got %v", clierr.CodeConfig, err)
	}
	if !strings.Contains(out.String(), "log.level") {
		t.Fatalf("dirty output should name the offending key: %s", out.String())
	}
}

func TestRunConfigValidateJSON(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(path, []byte("pricing:\n  warn_fraction: 2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := runConfigCommand(&out, configCommandOptions{Action: "validate", ConfigPath: path, JSON: true}); err != nil {
		t.Fatalf("validate json: %v", err)
	}
	var got struct {
		Valid      bool                     `json:"valid"`
		Violations []configschema.Violation `json:"violations"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.Valid || len(got.Violations) != 1 || got.Violations[0].Path != "pricing.warn_fraction" {
		t.Fatalf("json result = %+v", got)
	}

	clean := filepath.Join(dir, "clean.yaml")
	if err := os.WriteFile(clean, []byte("pricing:\n  warn_fraction: 0.5\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := runConfigCommand(&out, configCommandOptions{Action: "validate", ConfigPath: clean, JSON: true}); err != nil {
		t.Fatalf("validate clean json: %v", err)
	}
	if !strings.Contains(out.String(), `"violations": []`) {
		t.Fatalf("clean JSON should carry an empty array: %s", out.String())
	}
}

func TestRunConfigErrors(t *testing.T) {
	var out bytes.Buffer
	if err := runConfigCommand(&out, configCommandOptions{Action: "frob"}); err == nil || clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("unknown action: want usage, got %v", err)
	}
	out.Reset()
	if err := runConfigCommand(&out, configCommandOptions{Action: "validate"}); err == nil || clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("validate without a path: want usage, got %v", err)
	}
	out.Reset()
	if err := runConfigCommand(&out, configCommandOptions{Action: "validate", ConfigPath: filepath.Join(t.TempDir(), "missing.yaml")}); err == nil || clierr.CodeOf(err) != clierr.CodeConfig {
		t.Fatalf("missing file: want config, got %v", err)
	}
}
