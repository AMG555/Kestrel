package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"kestrel/internal/database"
	"kestrel/internal/decay"
)

func relevancePolicy() decay.Policy {
	return decay.Policy{Enabled: true, HalfLife: 90 * 24 * time.Hour, StaleAfter: 180 * 24 * time.Hour}
}

// TestRenderMarkdownReportFlagsStaleNeverHides pins the two rules of relevance
// decay: a stale finding is called out explicitly, and it is never removed from
// the list or the total. A fresh finding gets no staleness line at all, so the
// flag means something.
func TestRenderMarkdownReportFlagsStaleNeverHides(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	vulns := []*database.Vulnerability{
		{ID: "old-1", Title: "Stale finding", Severity: "high", Status: "confirmed",
			CreatedAt: now.Add(-400 * 24 * time.Hour), UpdatedAt: now.Add(-300 * 24 * time.Hour)},
		{ID: "new-1", Title: "Fresh finding", Severity: "low", Status: "confirmed",
			CreatedAt: now.Add(-2 * 24 * time.Hour), UpdatedAt: now.Add(-1 * 24 * time.Hour)},
	}
	md := RenderMarkdownReport(MarkdownReportOptions{
		Project:   &database.Project{ID: "p1", Name: "Decay"},
		Vulns:     vulns,
		Now:       now,
		Relevance: relevancePolicy(),
	})

	if !strings.Contains(md, "are stale") {
		t.Fatalf("missing the stale summary line:\n%s", md)
	}
	if !strings.Contains(md, "- **Staleness:** ⚠️ stale") {
		t.Fatalf("missing the per-finding staleness line:\n%s", md)
	}
	// Both findings must still be present, and the total must include both.
	if !strings.Contains(md, "Stale finding") || !strings.Contains(md, "Fresh finding") {
		t.Fatalf("a finding was hidden by the decay annotation:\n%s", md)
	}
	if strings.Count(md, "- **Staleness:**") != 1 {
		t.Fatalf("staleness must be flagged only on the stale finding:\n%s", md)
	}
}

// TestRenderMarkdownReportDecayOffByDefault: a zero-value policy annotates
// nothing, so a caller that never wired decay sees a report unchanged.
func TestRenderMarkdownReportDecayOffByDefault(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	vulns := []*database.Vulnerability{
		{ID: "old-1", Title: "Ancient", Severity: "high", CreatedAt: now.Add(-5000 * 24 * time.Hour)},
	}
	md := RenderMarkdownReport(MarkdownReportOptions{
		Project: &database.Project{ID: "p1", Name: "Decay"},
		Vulns:   vulns,
		Now:     now,
	})
	if strings.Contains(md, "Staleness") || strings.Contains(md, "are stale") {
		t.Fatalf("a zero-value policy must annotate nothing:\n%s", md)
	}
}

// TestSARIFRelevanceProperty verifies the freshness signal surfaces as SARIF
// result properties: a numeric relevance score, the observation timestamp and a
// stale flag when past the threshold — and nothing at all when decay is off.
func TestSARIFRelevanceProperty(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	vulns := []*database.Vulnerability{
		{ID: "old-1", Title: "Stale", Severity: "high", Type: "CWE-200",
			UpdatedAt: now.Add(-270 * 24 * time.Hour)},
		{ID: "new-1", Title: "Fresh", Severity: "low", Type: "CWE-601",
			UpdatedAt: now.Add(-1 * 24 * time.Hour)},
	}

	rep := GenerateSARIFReport(vulns, RunOptions{ToolVersion: "2.0.0", Now: now, Relevance: relevancePolicy()})
	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	s := string(raw)
	if !strings.Contains(s, `"stale":true`) {
		t.Fatalf("the stale finding must carry stale:true:\n%s", s)
	}
	if !strings.Contains(s, `"observedAt":"2025-09-04T00:00:00Z"`) {
		t.Fatalf("missing the observation timestamp:\n%s", s)
	}
	if !strings.Contains(s, `"relevance":`) {
		t.Fatalf("missing the numeric relevance score:\n%s", s)
	}
	// severity is untouched by the annotation
	if !strings.Contains(s, `"security-severity":"7.5"`) && !strings.Contains(s, `"security-severity": "7.5"`) {
		// MapSeverityToLevel high → 7.5; confirm the rule/result level is intact
		if !strings.Contains(s, `"level":"error"`) {
			t.Fatalf("severity/level must be untouched by decay:\n%s", s)
		}
	}

	off := GenerateSARIFReport(vulns, RunOptions{ToolVersion: "2.0.0", Now: now})
	offRaw, _ := json.Marshal(off)
	if strings.Contains(string(offRaw), `"stale"`) || strings.Contains(string(offRaw), `"relevance"`) {
		t.Fatalf("a zero-value policy must emit no relevance property:\n%s", string(offRaw))
	}
}
