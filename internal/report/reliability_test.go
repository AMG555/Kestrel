package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"kestrel/internal/database"
	"kestrel/internal/modeltier"
)

func reliabilityPolicy() modeltier.Policy {
	return modeltier.Policy{Enabled: true, Rules: modeltier.DefaultRules()}
}

// TestSARIFReliabilityProperty verifies the machine-derived reliability
// annotation surfaces as SARIF result properties, that it never overwrites the
// agent's own confidence, and that an unclassified or empty source model emits
// nothing at all.
func TestSARIFReliabilityProperty(t *testing.T) {
	vulns := []*database.Vulnerability{
		{
			ID:          "vuln-mini",
			Title:       "Inferred open redirect",
			Severity:    "high",
			Type:        "CWE-601",
			Target:      "https://api.target.com/login",
			Confidence:  "high",
			SourceModel: "gpt-4o-mini",
			CreatedAt:   time.Now(),
		},
		{
			ID:          "vuln-unmatched",
			Title:       "Unknown provenance finding",
			Severity:    "medium",
			Type:        "CWE-200",
			Target:      "https://api.target.com/",
			SourceModel: "kestrel-internal-unknown",
			CreatedAt:   time.Now(),
		},
		{
			ID:        "vuln-nomodel",
			Title:     "Curated finding",
			Severity:  "low",
			Type:      "CWE-693",
			Target:    "https://api.target.com/",
			CreatedAt: time.Now(),
		},
	}

	report := GenerateSARIFReport(vulns, RunOptions{ToolVersion: "2.0.0", Reliability: reliabilityPolicy()})
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	s := string(raw)

	if !strings.Contains(s, `"reliability":"low"`) {
		t.Fatalf("expected capped reliability property for the mini model:\n%s", s)
	}
	if !strings.Contains(s, `"modelTier":"economy"`) {
		t.Fatalf("expected modelTier economy:\n%s", s)
	}
	if !strings.Contains(s, `"reliabilityDiscounted":true`) {
		t.Fatalf("expected the cap to be flagged as a discount:\n%s", s)
	}
	if !strings.Contains(s, `"sourceModel":"gpt-4o-mini"`) {
		t.Fatalf("expected the source model to be recorded:\n%s", s)
	}
	// The agent's own confidence must survive untouched alongside the annotation.
	if !strings.Contains(s, `"confidence":"high"`) {
		t.Fatalf("agent confidence must be preserved:\n%s", s)
	}

	var parsed SARIFReport
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	for _, r := range parsed.Runs[0].Results {
		id, _ := r.Properties["id"].(string)
		if id == "vuln-nomodel" || id == "vuln-unmatched" {
			if _, ok := r.Properties["reliability"]; ok {
				t.Fatalf("%s should carry no reliability property: %#v", id, r.Properties)
			}
		}
	}
}

// TestSARIFReliabilityVerifiedOverridesTier: an oracle-verified finding is not
// discounted, even when a cheap model inferred it first.
func TestSARIFReliabilityVerifiedOverridesTier(t *testing.T) {
	vulns := []*database.Vulnerability{
		{
			ID:          "vuln-verified",
			Title:       "Proven SSRF",
			Severity:    "critical",
			Type:        "CWE-918",
			Target:      "https://api.target.com/proxy",
			Confidence:  "low",
			SourceModel: "gemini-1.5-flash",
			CreatedAt:   time.Now(),
		},
	}
	report := GenerateSARIFReport(vulns, RunOptions{
		ToolVersion: "2.0.0",
		Reliability: reliabilityPolicy(),
		Verdicts:    map[string]string{"vuln-verified": "verified"},
	})
	raw, _ := json.Marshal(report)
	s := string(raw)
	if !strings.Contains(s, `"reliability":"high"`) {
		t.Fatalf("verified finding should be lifted to high:\n%s", s)
	}
	if strings.Contains(s, `"reliabilityDiscounted":true`) {
		t.Fatalf("verified finding must not be discounted:\n%s", s)
	}
}

// TestMarkdownReliabilityLine verifies the Markdown report states the reliability
// cap and the discount explicitly rather than adjusting severity silently.
func TestMarkdownReliabilityLine(t *testing.T) {
	vulns := []*database.Vulnerability{
		{
			ID:          "v-md",
			Title:       "Possible reflected XSS",
			Severity:    "high",
			Confidence:  "high",
			SourceModel: "gpt-4o-mini",
			CreatedAt:   time.Now(),
		},
	}
	md := RenderMarkdownReport(MarkdownReportOptions{
		Project:     &database.Project{ID: "p", Name: "T"},
		Vulns:       vulns,
		GeneratedAt: time.Now(),
		Reliability: reliabilityPolicy(),
	})
	if !strings.Contains(md, "**Reliability:** `LOW`") {
		t.Fatalf("expected a reliability line:\n%s", md)
	}
	if !strings.Contains(md, "gpt-4o-mini") {
		t.Fatalf("expected the source model to be named:\n%s", md)
	}
	if !strings.Contains(md, "lower than the agent's own confidence") {
		t.Fatalf("expected the discount to be stated:\n%s", md)
	}
	// The agent's own confidence line must remain.
	if !strings.Contains(md, "**Confidence:** `HIGH` (analysis-only)") {
		t.Fatalf("agent confidence must be preserved:\n%s", md)
	}
}
