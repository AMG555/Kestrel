package report

import (
	"strings"
	"testing"

	"kestrel/internal/database"
)

// TestRenderHTMLReport_UnratedSeverityBadge pins that the shared HTML report
// never renders a raw or fabricated severity for a finding outside the closed
// vocabulary: it gets an explicit slate "Unrated" badge.
func TestRenderHTMLReport_UnratedSeverityBadge(t *testing.T) {
	vulns := []*database.Vulnerability{
		{ID: "u-1", Title: "Unrated thing", Severity: "sev:critical", Status: "confirmed"},
	}

	out := string(RenderHTMLReport(HTMLReportOptions{
		Project:    &database.Project{ID: "p-1", Name: "Unrated Project"},
		Vulns:      vulns,
		ShareToken: "tok-abc",
	}))

	if !strings.Contains(out, "badge badge-unrated") {
		t.Fatalf("unrated finding did not get an unrated badge:\n%s", out)
	}
	if !strings.Contains(out, ">Unrated</span>") {
		t.Fatalf("unrated finding did not render an explicit Unrated label:\n%s", out)
	}
	if strings.Contains(out, ">sev:critical</span>") {
		t.Fatalf("raw unrated severity leaked into the badge label:\n%s", out)
	}
}
