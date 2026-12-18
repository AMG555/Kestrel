package testcoverage

import (
	"strings"
	"testing"
)

func TestNormalizeEntryAliasesAndValidation(t *testing.T) {
	e := &Entry{
		ProjectID: "p1",
		Surface:   "  GET /admin  ",
		RiskArea:  "Access Control",
		Outcome:   "tested",
		Note:      "  tested with two roles  ",
	}
	if err := NormalizeEntry(e); err != nil {
		t.Fatal(err)
	}
	if e.Surface != "GET /admin" || e.RiskArea != "authorization" || e.Outcome != OutcomeTestedClean {
		t.Fatalf("normalized = %+v", e)
	}
	if e.Note != "tested with two roles" || e.Provenance != ProvenanceAgentReported {
		t.Fatalf("note/provenance = %q/%q", e.Note, e.Provenance)
	}

	for _, risk := range []string{"xss", "sqli", "ssrf", "xxe", "authn", "session"} {
		if _, err := NormalizeRiskArea(risk); err != nil {
			t.Errorf("alias %q rejected: %v", risk, err)
		}
	}
	for _, outcome := range []string{"tested_no_issue", "not_tested", "clean", "issue"} {
		if _, err := NormalizeOutcome(outcome); err != nil {
			t.Errorf("alias %q rejected: %v", outcome, err)
		}
	}

	if _, err := NormalizeRiskArea("invented_class"); err == nil {
		t.Fatal("unknown risk area accepted")
	}
	if _, err := NormalizeOutcome("done"); err == nil {
		t.Fatal("unknown outcome accepted")
	}
	if _, err := NormalizeSurface("   "); err == nil {
		t.Fatal("blank surface accepted")
	}
	if _, err := NormalizeSurface(strings.Repeat("a", maxSurfaceRunes+1)); err == nil {
		t.Fatal("overlong surface accepted")
	}
}

func TestNormalizeEntryFindingLinkRules(t *testing.T) {
	e := &Entry{ProjectID: "p1", Surface: "/login", RiskArea: "injection", Outcome: "finding_recorded"}
	if err := NormalizeEntry(e); err == nil || !strings.Contains(err.Error(), "vulnerability_id") {
		t.Fatalf("finding_recorded without link should fail, got %v", err)
	}
	e.VulnerabilityID = "v1"
	if err := NormalizeEntry(e); err != nil {
		t.Fatal(err)
	}
	e.Outcome = "tested_clean"
	if err := NormalizeEntry(e); err == nil || !strings.Contains(err.Error(), "may only be set") {
		t.Fatalf("clean entry with link should fail, got %v", err)
	}
	if err := NormalizeEntry(nil); err == nil {
		t.Fatal("nil entry accepted")
	}
	if err := NormalizeEntry(&Entry{Surface: "/x", RiskArea: "injection", Outcome: "tested_clean"}); err == nil || !strings.Contains(err.Error(), "project") {
		t.Fatalf("missing project accepted: %v", err)
	}
}

func TestBuildLedgerOrdersTalliesAndReconciles(t *testing.T) {
	entries := []*Entry{
		{ID: "e2", ProjectID: "p1", Surface: "GET /b", RiskArea: "injection", Outcome: OutcomeTestedClean, Provenance: ProvenanceAgentReported},
		{ID: "e1", ProjectID: "p1", Surface: "GET /a", RiskArea: "authorization", Outcome: OutcomeBlocked, Note: "WAF", Provenance: ProvenanceAgentReported},
		{ID: "e3", ProjectID: "p1", Surface: "GET /a", RiskArea: "injection", Outcome: OutcomeFindingRecorded, VulnerabilityID: "v1", Provenance: ProvenanceAgentReported},
	}
	l := BuildLedger(entries, ReconcileInput{
		Findings: []FindingRef{
			{ID: "v1", Title: "SQLi", Severity: "high"},
			{ID: "v2", Title: "XSS", Severity: "medium"},
		},
		MachineToolExecutions: 7,
	})
	if l == nil {
		t.Fatal("nil ledger")
	}
	if l.Provenance != ProvenanceAgentReported || l.Total != 3 || l.Tested != 2 {
		t.Fatalf("ledger = %+v", l)
	}
	if l.OutcomeCounts[OutcomeTestedClean] != 1 || l.OutcomeCounts[OutcomeBlocked] != 1 || l.OutcomeCounts[OutcomeFindingRecorded] != 1 {
		t.Fatalf("outcome counts = %+v", l.OutcomeCounts)
	}
	if l.Entries[0].Surface != "GET /a" || l.Entries[1].Surface != "GET /a" || l.Entries[2].Surface != "GET /b" {
		t.Fatalf("order = %+v", l.Entries)
	}
	r := l.Reconciliation
	if r.MachineToolExecutions != 7 || r.MachineFindings != 2 || r.AgentEntries != 3 || r.LinkedFindings != 1 {
		t.Fatalf("reconciliation = %+v", r)
	}
	if len(r.UnlinkedFindings) != 1 || r.UnlinkedFindings[0].ID != "v2" {
		t.Fatalf("unlinked = %+v", r.UnlinkedFindings)
	}
	if len(r.Warnings) != 1 || !strings.Contains(r.Warnings[0], "not linked") {
		t.Fatalf("warnings = %v", r.Warnings)
	}
	if !strings.Contains(l.Summary(), "agent_reported") || !strings.Contains(l.Summary(), "claims") {
		t.Fatalf("summary must state provenance and that entries are claims: %s", l.Summary())
	}

	// A link to a finding not in the report is surfaced as missing.
	l2 := BuildLedger(entries[:3], ReconcileInput{Findings: []FindingRef{{ID: "v1"}, {ID: "v2"}}})
	if l2.Reconciliation.LinkedFindings != 1 {
		t.Fatalf("linked = %+v", l2.Reconciliation)
	}
	l3 := BuildLedger([]*Entry{{ID: "e", Surface: "/x", RiskArea: "other", Outcome: OutcomeFindingRecorded, VulnerabilityID: "gone"}}, ReconcileInput{})
	if len(l3.Reconciliation.MissingLinkedFindings) != 1 || l3.Reconciliation.MissingLinkedFindings[0] != "gone" {
		t.Fatalf("missing links = %+v", l3.Reconciliation.MissingLinkedFindings)
	}
}

func TestBuildLedgerEmptyAndBookkeeping(t *testing.T) {
	if got := BuildLedger(nil, ReconcileInput{MachineToolExecutions: 5, Findings: []FindingRef{{ID: "v"}}}); got != nil {
		t.Fatalf("empty ledger should be nil to keep default reports unchanged, got %+v", got)
	}
	for _, name := range []string{"record_vulnerability", "list_test_coverage", "record_test_coverage", "upsert_project_fact", "exit"} {
		if !IsBookkeepingToolName(name) {
			t.Errorf("bookkeeping tool %q not recognized", name)
		}
	}
	for _, name := range []string{"http_request", "nuclei_scan", "shell"} {
		if IsBookkeepingToolName(name) {
			t.Errorf("probe tool %q wrongly treated as bookkeeping", name)
		}
	}
}
