package report

import (
	"strings"
	"testing"

	"kestrel/internal/database"
)

// TestRenderMarkdownReportDoesNotLaunderUnratedSeverity pins that a severity
// outside the closed vocabulary is counted and named as Unrated, never folded
// into the Informational bucket (which would silently re-rate a finding).
func TestRenderMarkdownReportDoesNotLaunderUnratedSeverity(t *testing.T) {
	vulns := []*database.Vulnerability{
		{ID: "v-1", Title: "Rated", Severity: "high", Status: "confirmed"},
		{ID: "v-2", Title: "Unrated", Severity: "sev:critical", Status: "confirmed"},
	}
	md := RenderMarkdownReport(MarkdownReportOptions{
		Project: &database.Project{ID: "p1", Name: "Unrated Project"},
		Vulns:   vulns,
	})

	if !strings.Contains(md, "| ⚫ Unrated | 1 |") {
		t.Fatalf("unrated finding was not reported as Unrated:\n%s", md)
	}
	if !strings.Contains(md, "| ⚪ Informational | 0 |") {
		t.Fatalf("unrated finding was laundered into Informational:\n%s", md)
	}
	if !strings.Contains(md, "| **Total** | **2** |") {
		t.Fatalf("total no longer accounts for the unrated finding:\n%s", md)
	}
	if !strings.Contains(md, "severity outside the recognised vocabulary") {
		t.Fatalf("missing the unrated warning:\n%s", md)
	}
	// The finding body must name it too, not invent a band for it.
	if !strings.Contains(md, "[UNRATED] Unrated") {
		t.Fatalf("finding body did not name the unrated severity:\n%s", md)
	}
	if strings.Contains(md, "[INFO]") {
		t.Fatalf("finding body invented an Informational band:\n%s", md)
	}
}
