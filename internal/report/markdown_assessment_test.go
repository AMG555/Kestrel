package report

import (
	"strings"
	"testing"
	"time"

	"kestrel/internal/database"
	"kestrel/internal/mcp"
	"kestrel/internal/runstate"
)

func TestRenderMarkdownReport_IncompleteCaveat(t *testing.T) {
	assessment := runstate.NewAssessment()
	assessment.Observe(runstate.CodeOperationBlocked, 1, "exploit-runner")
	cov := runstate.NewCoverage()
	cov.Record("nuclei", false, runstate.MachineObserved, "blocked by policy")

	md := RenderMarkdownReport(MarkdownReportOptions{
		Project:     &database.Project{ID: "p1", Name: "Acme"},
		Vulns:       nil,
		GeneratedAt: time.Unix(0, 0).UTC(),
		Assessment:  assessment,
		Coverage:    cov,
	})

	if !strings.Contains(md, "did not fully complete") {
		t.Fatalf("executive summary must not present an incomplete run as clean:\n%s", md)
	}
	if !strings.Contains(md, "## Coverage & Assessment Completeness") {
		t.Fatalf("expected completeness section")
	}
	if !strings.Contains(md, "INCOMPLETE") {
		t.Fatalf("expected INCOMPLETE state")
	}
	if !strings.Contains(md, "Coverage Ledger") || !strings.Contains(md, "machine_observed") {
		t.Fatalf("expected coverage ledger with provenance")
	}
}

func TestRenderMarkdownReport_CompleteClean(t *testing.T) {
	md := RenderMarkdownReport(MarkdownReportOptions{
		Project:     &database.Project{ID: "p1", Name: "Acme"},
		Assessment:  runstate.NewAssessment(),
		Coverage:    runstate.NewCoverage(),
		GeneratedAt: time.Unix(0, 0).UTC(),
	})
	if strings.Contains(md, "did not fully complete") {
		t.Fatalf("a complete assessment must not carry the incomplete caveat")
	}
	if !strings.Contains(md, "No confirmed vulnerabilities were identified") {
		t.Fatalf("expected the clean statement")
	}
}

func TestRenderMarkdownReport_DecisionLog(t *testing.T) {
	md := RenderMarkdownReport(MarkdownReportOptions{
		Project: &database.Project{ID: "p1", Name: "Acme"},
		Decisions: []*database.DecisionLogEntry{
			{
				Sequence:   1,
				Hypothesis: "Login may be injectable",
				Action:     "Send quote-balancing payload",
				Rationale:  "Cheapest first probe",
				Result:     "500 SQL error",
				CreatedAt:  time.Unix(0, 0).UTC(),
			},
		},
		GeneratedAt: time.Unix(0, 0).UTC(),
	})
	if !strings.Contains(md, "## Decision Log") {
		t.Fatalf("expected decision log section")
	}
	if !strings.Contains(md, "Login may be injectable") || !strings.Contains(md, "Cheapest first probe") {
		t.Fatalf("expected decision fields rendered:\n%s", md)
	}
}

func TestBuildCoverageFromExecutions(t *testing.T) {
	cov := BuildCoverage([]*mcp.ToolExecution{
		{ToolName: "nmap", Status: "completed"},
		{ToolName: "sqlmap", Status: "blocked"},
		{ToolName: "nuclei", Status: "hard_timeout"},
	})
	if cov.TestedCount() != 1 {
		t.Fatalf("tested = %d, want 1", cov.TestedCount())
	}
	if cov.UntestedCount() != 2 {
		t.Fatalf("untested = %d, want 2", cov.UntestedCount())
	}
}
