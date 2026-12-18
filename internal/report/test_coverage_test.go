package report

import (
	"strings"
	"testing"
	"time"

	"kestrel/internal/database"
	"kestrel/internal/mcp"
	"kestrel/internal/testcoverage"
)

func TestTestCoverageLedgerRendersWithAgentProvenanceAndMachineReconciliation(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	vuln := &database.Vulnerability{ID: "v-1", Title: "SQL injection", Severity: "high"}
	entries := []*testcoverage.Entry{
		{ID: "e-1", ProjectID: "p1", Surface: "POST /login", RiskArea: "injection", Outcome: "finding_recorded", VulnerabilityID: "v-1", Note: "UNION reflected error", Provenance: testcoverage.ProvenanceAgentReported},
		{ID: "e-2", ProjectID: "p1", Surface: "GET /health", RiskArea: "information_disclosure", Outcome: "tested_clean", Note: "no version headers", Provenance: testcoverage.ProvenanceAgentReported},
	}
	execs := []*mcp.ToolExecution{
		{ID: "x1", ToolName: "http_request", Status: mcp.ToolExecutionStatusCompleted},
		{ID: "x2", ToolName: "record_vulnerability", Status: mcp.ToolExecutionStatusCompleted},
		{ID: "x3", ToolName: "http_request", Status: mcp.ToolExecutionStatusBlocked},
	}

	doc := BuildDocument(BuildInput{
		Project:             &database.Project{ID: "p1", Name: "Acme"},
		Vulns:               []*database.Vulnerability{vuln},
		TestCoverageEntries: entries,
		ToolExecutions:      execs,
		GeneratedAt:         now,
	})
	if doc.TestCoverage == nil {
		t.Fatal("agent-reported ledger missing from document")
	}
	if doc.TestCoverage.Provenance != testcoverage.ProvenanceAgentReported {
		t.Fatalf("ledger provenance = %q", doc.TestCoverage.Provenance)
	}
	if doc.TestCoverage.Total != 2 || doc.TestCoverage.Tested != 2 {
		t.Fatalf("totals = %+v", doc.TestCoverage)
	}
	r := doc.TestCoverage.Reconciliation
	if r == nil {
		t.Fatal("reconciliation block missing")
	}
	if r.MachineToolExecutions != 1 {
		t.Fatalf("machine executions = %d, want 1 (bookkeeping and blocked calls excluded)", r.MachineToolExecutions)
	}
	if r.MachineFindings != 1 || r.LinkedFindings != 1 || len(r.UnlinkedFindings) != 0 {
		t.Fatalf("reconciliation = %+v", r)
	}

	md := RenderMarkdownDocument(doc)
	for _, want := range []string{"### Agent-Reported Test Coverage", "agent_reported", "Machine-observed reconciliation", "`POST /login`", "`tested_clean`"} {
		if !strings.Contains(md, want) {
			t.Fatalf("markdown missing %q:\n%s", want, md)
		}
	}
	// The host-level ledger remains separate from the agent-reported ledger.
	if strings.Contains(md, "### Surface Coverage") {
		t.Fatalf("empty host surface ledger should not be rendered:\n%s", md)
	}
}

func TestTestCoverageReconciliationFlagsUnlinkedFinding(t *testing.T) {
	t.Parallel()
	entries := []*testcoverage.Entry{
		{ID: "e-1", ProjectID: "p1", Surface: "/", RiskArea: "authentication", Outcome: "tested_clean", Provenance: testcoverage.ProvenanceAgentReported},
	}
	doc := BuildDocument(BuildInput{
		Vulns:               []*database.Vulnerability{{ID: "v-orphan", Title: "Open redirect", Severity: "medium"}},
		TestCoverageEntries: entries,
		GeneratedAt:         time.Unix(0, 0).UTC(),
	})
	if doc.TestCoverage == nil || doc.TestCoverage.Reconciliation == nil {
		t.Fatal("ledger/reconciliation missing")
	}
	r := doc.TestCoverage.Reconciliation
	if len(r.UnlinkedFindings) != 1 || r.UnlinkedFindings[0].ID != "v-orphan" {
		t.Fatalf("unlinked findings = %+v", r.UnlinkedFindings)
	}
	md := RenderMarkdownDocument(doc)
	if !strings.Contains(md, "Findings not linked by any agent-reported coverage entry") || !strings.Contains(md, "`v-orphan`") {
		t.Fatalf("markdown did not surface the unlinked finding:\n%s", md)
	}
}

func TestTestCoverageLedgerRoundTripsThroughJSON(t *testing.T) {
	t.Parallel()
	doc := BuildDocument(BuildInput{
		TestCoverageEntries: []*testcoverage.Entry{
			{ID: "e-1", ProjectID: "p1", Surface: "/admin", RiskArea: "authorization", Outcome: "blocked", Note: "403 from WAF", Provenance: testcoverage.ProvenanceAgentReported},
		},
		GeneratedAt: time.Unix(0, 0).UTC(),
	})
	data, err := MarshalDocument(doc, MarshalOptions{Pretty: true})
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseDocument(data)
	if err != nil {
		t.Fatal(err)
	}
	if back.TestCoverage == nil || back.TestCoverage.Total != 1 || back.TestCoverage.Entries[0].Outcome != "blocked" {
		t.Fatalf("test coverage did not round-trip: %+v", back.TestCoverage)
	}
	if RenderMarkdownDocument(back) != RenderMarkdownDocument(doc) {
		t.Fatal("round-tripped document rendered differently")
	}
}

func TestBuildDocumentLeavesDefaultShapeUnchangedWithoutCoverageEntries(t *testing.T) {
	t.Parallel()
	doc := BuildDocument(BuildInput{
		Vulns:          []*database.Vulnerability{{ID: "v-1", Title: "x", Severity: "low"}},
		ToolExecutions: []*mcp.ToolExecution{{ToolName: "http_request", Status: mcp.ToolExecutionStatusCompleted}},
		GeneratedAt:    time.Unix(0, 0).UTC(),
	})
	if doc.TestCoverage != nil {
		t.Fatalf("empty opt-in ledger must not appear in a default report: %+v", doc.TestCoverage)
	}
	data, err := MarshalDocument(doc, MarshalOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), `"test_coverage"`) {
		t.Fatalf("empty opt-in ledger leaked into JSON: %s", data)
	}
}
