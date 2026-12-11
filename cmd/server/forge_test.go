package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kestrel/internal/clierr"
	"kestrel/internal/config"
	"kestrel/internal/forge"

	"go.uber.org/zap"
)

// forgeStubCompleter is a deterministic forge.Completer for CLI tests.
type forgeStubCompleter struct{ response string }

func (s forgeStubCompleter) Complete(context.Context, string, string) (string, error) {
	return s.response, nil
}

// forgedTemplateJSON is a schema-valid draft the stub model returns.
const forgedTemplateJSON = `{
  "id": "advisory-ssrf",
  "name": "Advisory SSRF",
  "description": "Detect and prove server-side request forgery described by the advisory.",
  "match": {"types": ["ssrf"], "title_contains": ["server-side request forgery"]},
  "steps": [
    {"id": "target", "type": "target", "label": "Engagement target", "risk_score": 10},
    {"id": "detect", "type": "tool", "label": "Detect: callback probe", "risk_score": 20, "weight": 8},
    {"id": "finding", "type": "vulnerability", "label": "Suspected SSRF", "risk_score": 80, "edge_type": "leads_to"},
    {"id": "verify", "type": "exploit", "label": "Verify: out-of-band callback proves fetch", "verified": true, "risk_score": 70, "edge_type": "exploits"},
    {"id": "report", "type": "vulnerability", "label": "Confirmed SSRF (reported)", "risk_score": 85, "edge_type": "enables"}
  ]
}`

// withForgeCompleter swaps the model completer for the duration of a test.
func withForgeCompleter(t *testing.T, response string) {
	t.Helper()
	prev := forgeCompleterFactory
	forgeCompleterFactory = func(config.OpenAIConfig, *zap.Logger) forge.Completer {
		return forgeStubCompleter{response: response}
	}
	t.Cleanup(func() { forgeCompleterFactory = prev })
}

func TestRunForgeDraftValidateApprove(t *testing.T) {
	withForgeCompleter(t, "```json\n"+forgedTemplateJSON+"\n```")

	dir := t.TempDir()
	advisoryPath := filepath.Join(dir, "advisory.txt")
	if err := os.WriteFile(advisoryPath, []byte("Server-side request forgery in the fetch helper."), 0o644); err != nil {
		t.Fatalf("write advisory: %v", err)
	}
	draftPath := filepath.Join(dir, "draft.json")
	templatesDir := filepath.Join(dir, "templates")

	cfg := &config.Config{}
	cfg.OpenAI.APIKey = "test-key"
	cfg.OpenAI.Model = "test-model"

	var out bytes.Buffer
	if err := runForgeCommand(&out, forgeCommandOptions{
		Action:       "draft",
		AdvisoryFile: advisoryPath,
		Out:          draftPath,
	}, cfg, zap.NewNop()); err != nil {
		t.Fatalf("draft: %v\n%s", err, out.String())
	}
	if _, err := os.Stat(draftPath); err != nil {
		t.Fatalf("draft not written: %v", err)
	}

	// validate should accept the drafted template and report it unreviewed.
	out.Reset()
	if err := runForgeCommand(&out, forgeCommandOptions{Action: "validate", Out: draftPath, JSON: true}, cfg, zap.NewNop()); err != nil {
		t.Fatalf("validate: %v", err)
	}
	var vres struct {
		Valid    bool `json:"valid"`
		Reviewed bool `json:"reviewed"`
	}
	if err := json.Unmarshal(out.Bytes(), &vres); err != nil {
		t.Fatalf("decode validate JSON: %v (%s)", err, out.String())
	}
	if !vres.Valid || vres.Reviewed {
		t.Fatalf("validate = %+v, want valid and unreviewed", vres)
	}

	// approve installs the template into the operator directory.
	out.Reset()
	if err := runForgeCommand(&out, forgeCommandOptions{
		Action:       "approve",
		Out:          draftPath,
		Reviewer:     "alice",
		TemplatesDir: templatesDir,
	}, cfg, zap.NewNop()); err != nil {
		t.Fatalf("approve: %v", err)
	}
	installed := filepath.Join(templatesDir, "advisory-ssrf.json")
	data, err := os.ReadFile(installed)
	if err != nil {
		t.Fatalf("installed template missing: %v", err)
	}
	var tmpl struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(data, &tmpl); err != nil || tmpl.ID != "advisory-ssrf" {
		t.Fatalf("installed template = %s (err=%v)", data, err)
	}
}

func TestRunForgeDraftRequiresModel(t *testing.T) {
	advisoryPath := filepath.Join(t.TempDir(), "adv.txt")
	if err := os.WriteFile(advisoryPath, []byte("an advisory body"), 0o644); err != nil {
		t.Fatalf("write advisory: %v", err)
	}
	cfg := &config.Config{} // no api key or model
	err := runForgeCommand(&bytes.Buffer{}, forgeCommandOptions{
		Action:       "draft",
		AdvisoryFile: advisoryPath,
		Out:          filepath.Join(t.TempDir(), "draft.json"),
	}, cfg, zap.NewNop())
	if clierr.CodeOf(err) != clierr.CodeConfig {
		t.Fatalf("err = %v (code %q), want config error", err, clierr.CodeOf(err))
	}
}

func TestRunForgeValidateRejectsInvalidDraft(t *testing.T) {
	draftPath := filepath.Join(t.TempDir(), "draft.json")
	// A draft that parses but has no verification checkpoint.
	if err := os.WriteFile(draftPath, []byte(`{
		"version": 1,
		"advisory_digest": "deadbeef",
		"template": {"id":"no-verify","name":"No verify","match":{"types":["x"]},
			"steps":[{"id":"target","type":"target"},{"id":"a","type":"tool"},{"id":"b","type":"vulnerability"}]}
	}`), 0o644); err != nil {
		t.Fatalf("write draft: %v", err)
	}
	err := runForgeCommand(&bytes.Buffer{}, forgeCommandOptions{Action: "validate", Out: draftPath}, &config.Config{}, zap.NewNop())
	if clierr.CodeOf(err) != clierr.CodeQualityGate {
		t.Fatalf("err = %v (code %q), want quality-gate error", err, clierr.CodeOf(err))
	}
	// It must also not be approvable.
	err = runForgeCommand(&bytes.Buffer{}, forgeCommandOptions{Action: "approve", Out: draftPath, Reviewer: "bob", TemplatesDir: t.TempDir()}, &config.Config{}, zap.NewNop())
	if clierr.CodeOf(err) != clierr.CodeQualityGate {
		t.Fatalf("approve err = %v (code %q), want quality-gate error", err, clierr.CodeOf(err))
	}
}

func TestRunForgeApproveNeedsDirectory(t *testing.T) {
	withForgeCompleter(t, forgedTemplateJSON)
	cfg := &config.Config{}
	cfg.OpenAI.APIKey = "k"
	cfg.OpenAI.Model = "m"
	dir := t.TempDir()
	advisoryPath := filepath.Join(dir, "adv.txt")
	if err := os.WriteFile(advisoryPath, []byte("advisory text"), 0o644); err != nil {
		t.Fatalf("write advisory: %v", err)
	}
	draftPath := filepath.Join(dir, "draft.json")
	if err := runForgeCommand(&bytes.Buffer{}, forgeCommandOptions{Action: "draft", AdvisoryFile: advisoryPath, Out: draftPath}, cfg, zap.NewNop()); err != nil {
		t.Fatalf("draft: %v", err)
	}
	// No directory configured and none passed => config error.
	err := runForgeCommand(&bytes.Buffer{}, forgeCommandOptions{Action: "approve", Out: draftPath, Reviewer: "bob"}, cfg, zap.NewNop())
	if clierr.CodeOf(err) != clierr.CodeConfig {
		t.Fatalf("err = %v (code %q), want config error", err, clierr.CodeOf(err))
	}
	if !strings.Contains(err.Error(), "template directory") {
		t.Fatalf("err = %q, want it to mention the template directory", err)
	}
}
