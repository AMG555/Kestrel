package attackchain

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestValidateTemplateAcceptsEveryBuiltin(t *testing.T) {
	for _, tmpl := range builtinTemplates {
		if issues := ValidateTemplate(tmpl); len(issues) != 0 {
			t.Errorf("builtin %q failed validation: %v", tmpl.ID, issues)
		}
	}
}

func TestValidateTemplateRejects(t *testing.T) {
	valid := ChainTemplate{
		ID:    "sample",
		Name:  "Sample",
		Match: ChainTemplateMatch{Types: []string{"cwe-1"}},
		Steps: []ChainTemplateStep{
			{ID: "target", Type: StepTypeTarget, Label: "t"},
			{ID: "finding", Type: StepTypeVulnerability, Label: "f"},
			{ID: "verify", Type: StepTypeExploit, Label: "v", Verified: true},
		},
	}
	if issues := ValidateTemplate(valid); len(issues) != 0 {
		t.Fatalf("baseline should be valid: %v", issues)
	}

	cases := map[string]func(*ChainTemplate){
		"bad id":            func(c *ChainTemplate) { c.ID = "Not Kebab" },
		"empty name":        func(c *ChainTemplate) { c.Name = "" },
		"no match":          func(c *ChainTemplate) { c.Match = ChainTemplateMatch{} },
		"too few steps":     func(c *ChainTemplate) { c.Steps = c.Steps[:2] },
		"first not target":  func(c *ChainTemplate) { c.Steps[0].Type = StepTypeTool },
		"unknown type":      func(c *ChainTemplate) { c.Steps[1].Type = "wizard" },
		"unknown edge":      func(c *ChainTemplate) { c.Steps[1].EdgeType = "teleports" },
		"no verified":       func(c *ChainTemplate) { c.Steps[2].Verified = false },
		"risk out of range": func(c *ChainTemplate) { c.Steps[1].RiskScore = 101 },
		"weight out range":  func(c *ChainTemplate) { c.Steps[1].Weight = 11 },
		"dup step id":       func(c *ChainTemplate) { c.Steps[1].ID = "target" },
		"missing step id":   func(c *ChainTemplate) { c.Steps[1].ID = "" },
	}
	for name, mutate := range cases {
		c := valid
		c.Steps = append([]ChainTemplateStep(nil), valid.Steps...)
		c.Match.Types = append([]string(nil), valid.Match.Types...)
		mutate(&c)
		if issues := ValidateTemplate(c); len(issues) == 0 {
			t.Errorf("%s: expected validation issues, got none", name)
		}
	}
}

func TestLoadTemplatesDirRoundTrip(t *testing.T) {
	dir := t.TempDir()
	tmpl := ChainTemplate{
		ID:    "forged-sample",
		Name:  "Forged sample",
		Match: ChainTemplateMatch{Types: []string{"cwe-777"}},
		Steps: []ChainTemplateStep{
			{ID: "target", Type: StepTypeTarget, Label: "t"},
			{ID: "detect", Type: StepTypeTool, Label: "d", Weight: 8},
			{ID: "verify", Type: StepTypeExploit, Label: "v", Verified: true, EdgeType: EdgeExploits},
			{ID: "report", Type: StepTypeVulnerability, Label: "r", EdgeType: EdgeEnables},
		},
	}
	data, _ := json.MarshalIndent(tmpl, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, "forged-sample.json"), data, 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	// A non-JSON file is ignored, not an error.
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("ignore me"), 0o644); err != nil {
		t.Fatalf("write notes: %v", err)
	}

	loaded, err := LoadTemplatesDir(dir)
	if err != nil {
		t.Fatalf("LoadTemplatesDir: %v", err)
	}
	if len(loaded) != 1 || loaded[0].ID != "forged-sample" {
		t.Fatalf("loaded = %+v", loaded)
	}

	if extra, err := LoadTemplatesDir(""); err != nil || extra != nil {
		t.Fatalf("empty dir = %v, %v", extra, err)
	}
	if extra, err := LoadTemplatesDir(filepath.Join(dir, "does-not-exist")); err != nil || extra != nil {
		t.Fatalf("missing dir = %v, %v", extra, err)
	}
}

func TestLoadTemplatesDirRejectsBadInput(t *testing.T) {
	write := func(dir, name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatalf("write: %v", err)
		}
	}

	t.Run("invalid template", func(t *testing.T) {
		dir := t.TempDir()
		write(dir, "bad.json", `{"id":"bad","name":"Bad","match":{"types":["x"]},"steps":[]}`)
		if _, err := LoadTemplatesDir(dir); err == nil {
			t.Fatal("expected an error for a template with too few steps")
		}
	})

	t.Run("collides with builtin", func(t *testing.T) {
		dir := t.TempDir()
		write(dir, "dup.json", `{
			"id":"ssrf","name":"Dup","match":{"types":["ssrf"]},
			"steps":[
				{"id":"target","type":"target","label":"t"},
				{"id":"v","type":"exploit","label":"v","verified":true},
				{"id":"r","type":"vulnerability","label":"r"}
			]}`)
		if _, err := LoadTemplatesDir(dir); err == nil {
			t.Fatal("expected a collision error with the shipped ssrf template")
		}
	})

	t.Run("malformed json", func(t *testing.T) {
		dir := t.TempDir()
		write(dir, "broken.json", `{not json`)
		if _, err := LoadTemplatesDir(dir); err == nil {
			t.Fatal("expected a parse error")
		}
	})
}

func TestExtraTemplatesVisibleToLookups(t *testing.T) {
	// This test mutates the process-wide registry, so it is not parallel.
	t.Cleanup(func() { SetExtraTemplates(nil) })

	extra := ChainTemplate{
		ID:    "forged-lookup",
		Name:  "Forged lookup",
		Match: ChainTemplateMatch{Types: []string{"cwe-999"}},
		Steps: []ChainTemplateStep{
			{ID: "target", Type: StepTypeTarget, Label: "t"},
			{ID: "detect", Type: StepTypeTool, Label: "d"},
			{ID: "verify", Type: StepTypeExploit, Label: "v", Verified: true},
		},
	}
	SetExtraTemplates([]ChainTemplate{extra})

	if got, ok := FindTemplate("forged-lookup"); !ok || got.Name != "Forged lookup" {
		t.Fatalf("FindTemplate did not see the operator template: %+v ok=%v", got, ok)
	}
	// The shipped set is still found.
	if _, ok := FindTemplate("ssrf"); !ok {
		t.Fatal("FindTemplate lost the shipped templates")
	}
	// Listings include it.
	found := false
	for _, tmpl := range AllTemplates() {
		if tmpl.ID == "forged-lookup" {
			found = true
		}
	}
	if !found {
		t.Fatal("AllTemplates did not include the operator template")
	}
	// Matching includes it.
	matched := MatchTemplates("CWE-999", "")
	if len(matched) == 0 || matched[0].ID != "forged-lookup" {
		t.Fatalf("MatchTemplates did not surface the operator template: %+v", matched)
	}
}
