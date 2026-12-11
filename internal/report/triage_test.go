package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"kestrel/internal/database"
	"kestrel/internal/triage"
)

func triageFixture() []*database.Vulnerability {
	now := time.Now().UTC()
	return []*database.Vulnerability{
		{
			ID: "bare-1", Title: "Bare Finding", Severity: "high", Status: "suspected",
			Target: "https://example.test/a", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "rich-1", Title: "Rich Finding", Severity: "critical", Status: "confirmed",
			Target: "https://example.test/b", Evidence: strings.Repeat("evidence ", 30),
			ReproSteps: "1. do the thing", Recommendation: "patch it", CVSSScore: 9.1,
			CreatedAt: now, UpdatedAt: now,
		},
	}
}

func TestMarkdownTriageAnnotation(t *testing.T) {
	t.Parallel()

	off := RenderMarkdownReport(MarkdownReportOptions{Vulns: triageFixture()})
	if strings.Contains(off, "Triage (heuristic)") {
		t.Fatal("a disabled scoring policy must annotate nothing")
	}

	on := RenderMarkdownReport(MarkdownReportOptions{
		Vulns:   triageFixture(),
		Scoring: triage.Policy{Enabled: true},
	})
	if !strings.Contains(on, "Triage (heuristic)") {
		t.Fatal("an enabled scoring policy must render a triage line")
	}
	if !strings.Contains(on, triage.LabelLikelyFalsePositive) {
		t.Fatalf("the bare finding should be labeled likely-false-positive:\n%s", on)
	}
	// The label never suppresses: both findings must still be present.
	for _, title := range []string{"Bare Finding", "Rich Finding"} {
		if !strings.Contains(on, title) {
			t.Fatalf("finding %q disappeared from the report", title)
		}
	}
}

func TestSARIFFTriageProperty(t *testing.T) {
	t.Parallel()

	rep := GenerateSARIFReport(triageFixture(), RunOptions{Scoring: triage.Policy{Enabled: true}})
	if len(rep.Runs) == 0 || len(rep.Runs[0].Results) == 0 {
		t.Fatal("expected results")
	}
	sawTriage := false
	for _, r := range rep.Runs[0].Results {
		raw, ok := r.Properties["triage"]
		if !ok {
			t.Fatalf("result %s has no triage property", r.RuleID)
		}
		sawTriage = true
		blob, err := json.Marshal(raw)
		if err != nil {
			t.Fatalf("marshal triage property: %v", err)
		}
		if !strings.Contains(string(blob), "label") {
			t.Fatalf("triage property missing a label: %s", blob)
		}
	}
	if !sawTriage {
		t.Fatal("no triage property was emitted")
	}

	// Disabled: no triage property at all.
	off := GenerateSARIFReport(triageFixture(), RunOptions{})
	for _, r := range off.Runs[0].Results {
		if _, ok := r.Properties["triage"]; ok {
			t.Fatal("a disabled scoring policy must not emit a triage property")
		}
	}
}

func TestSARIFFTriageDuplicateRaisesLikelihood(t *testing.T) {
	t.Parallel()

	now := time.Now().UTC()
	// Two findings with the same rule + target + title share a fingerprint, so
	// each looks more false-positive-like than a lone copy would.
	dupes := []*database.Vulnerability{
		{ID: "d1", Title: "Same", Severity: "medium", Target: "https://example.test/z", Evidence: "x", CreatedAt: now, UpdatedAt: now},
		{ID: "d2", Title: "Same", Severity: "medium", Target: "https://example.test/z", Evidence: "x", CreatedAt: now, UpdatedAt: now},
	}
	p := triage.Policy{Enabled: true}
	rep := GenerateSARIFReport(dupes, RunOptions{Scoring: p})
	for _, r := range rep.Runs[0].Results {
		raw := r.Properties["triage"].(map[string]interface{})
		if raw["fpLikelihood"].(int) == 0 {
			t.Fatalf("a duplicated finding should carry a non-zero false-positive likelihood: %v", raw)
		}
	}
}
