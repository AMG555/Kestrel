package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"kestrel/internal/clierr"
	"kestrel/internal/config"
)

func scanModeTestConfig() *config.Config {
	cfg := &config.Config{}
	cfg.Agent.MaxIterations = 30
	cfg.Agent.ToolTimeoutMinutes = 10
	cfg.Scan.Mode = "standard"
	return cfg
}

func TestRunScanModeListShowsVocabulary(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	if err := runScanModeCommand(&out, scanModeCommandOptions{Action: "list"}, scanModeTestConfig()); err != nil {
		t.Fatalf("list: %v", err)
	}
	for _, mode := range []string{"quick", "standard", "deep", "diff"} {
		if !strings.Contains(out.String(), mode) {
			t.Fatalf("list output missing %q:\n%s", mode, out.String())
		}
	}

	out.Reset()
	if err := runScanModeCommand(&out, scanModeCommandOptions{Action: "list", JSON: true}, scanModeTestConfig()); err != nil {
		t.Fatalf("list json: %v", err)
	}
	var tiers []map[string]any
	if err := json.Unmarshal(out.Bytes(), &tiers); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(tiers) != 4 {
		t.Fatalf("json tiers = %d", len(tiers))
	}
}

func TestRunScanModeShowPreviewsChanges(t *testing.T) {
	t.Parallel()
	cfg := scanModeTestConfig()

	var out bytes.Buffer
	if err := runScanModeCommand(&out, scanModeCommandOptions{Action: "show", Mode: "quick"}, cfg); err != nil {
		t.Fatalf("show: %v", err)
	}
	got := out.String()
	if !strings.Contains(got, "agent.tool_timeout_minutes") || !strings.Contains(got, "10 -> 2") {
		t.Fatalf("show output should preview the tool-timeout change:\n%s", got)
	}
	// Preview is read-only.
	if cfg.Agent.ToolTimeoutMinutes != 10 {
		t.Fatalf("show mutated the configuration: %d", cfg.Agent.ToolTimeoutMinutes)
	}

	// No mode flag falls back to config.scan.mode (standard = no changes).
	out.Reset()
	if err := runScanModeCommand(&out, scanModeCommandOptions{Action: "show"}, cfg); err != nil {
		t.Fatalf("show default: %v", err)
	}
	if !strings.Contains(out.String(), "no knob changes") {
		t.Fatalf("standard should be a no-op:\n%s", out.String())
	}
}

func TestRunScanModeShowDiffNotesScope(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	if err := runScanModeCommand(&out, scanModeCommandOptions{Action: "show", Mode: "diff"}, scanModeTestConfig()); err != nil {
		t.Fatalf("show diff: %v", err)
	}
	if !strings.Contains(out.String(), "requires an enforced scope file") {
		t.Fatalf("diff must flag its scope requirement:\n%s", out.String())
	}
}

func TestRunScanModeShowJSON(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	if err := runScanModeCommand(&out, scanModeCommandOptions{Action: "show", Mode: "deep", JSON: true}, scanModeTestConfig()); err != nil {
		t.Fatalf("show json: %v", err)
	}
	var got struct {
		Mode          string `json:"mode"`
		RequiresScope bool   `json:"requiresScope"`
		Changes       []struct {
			Key  string `json:"key"`
			From string `json:"from"`
			To   string `json:"to"`
		} `json:"changes"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.Mode != "deep" || got.RequiresScope || len(got.Changes) != 3 {
		t.Fatalf("json result = %+v", got)
	}
}

func TestRunScanModeErrors(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	if err := runScanModeCommand(&out, scanModeCommandOptions{Action: "frob"}, scanModeTestConfig()); err == nil || clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("unknown action: want usage, got %v", err)
	}
	out.Reset()
	if err := runScanModeCommand(&out, scanModeCommandOptions{Action: "show", Mode: "turbo"}, scanModeTestConfig()); err == nil || clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("unknown mode: want usage, got %v", err)
	}
	out.Reset()
	if err := runScanModeCommand(&out, scanModeCommandOptions{Action: "show"}, nil); err == nil || clierr.CodeOf(err) != clierr.CodeConfig {
		t.Fatalf("nil config: want config, got %v", err)
	}
}
