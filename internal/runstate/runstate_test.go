package runstate

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestAssessmentSoftVsHard(t *testing.T) {
	a := NewAssessment()
	a.Observe(CodeToolExecutionFailed, 2, "nmap", "nmap")
	if a.Incomplete() {
		t.Fatalf("a soft reason must not mark the assessment incomplete")
	}
	if !a.HasAny() {
		t.Fatalf("expected reasons to be recorded")
	}
	if got := a.Summary(); !strings.Contains(got, "advisory") {
		t.Fatalf("soft-only summary should mention advisory, got %q", got)
	}

	a.Observe(CodeToolExecutionTimeout, 1)
	if !a.Incomplete() {
		t.Fatalf("a hard reason must mark the assessment incomplete")
	}
}

func TestAssessmentUnknownCodeFoldsToManual(t *testing.T) {
	a := NewAssessment()
	a.Observe(Code("not-a-real-code"), 1)
	if len(a.Codes()) != 1 || a.Codes()[0] != CodeManual {
		t.Fatalf("unknown code must fold to CodeManual, got %v", a.Codes())
	}
	if !a.Incomplete() {
		t.Fatalf("manual is a hard reason")
	}
}

func TestAssessmentSamplesBoundedAndSanitized(t *testing.T) {
	a := NewAssessment()
	for i := 0; i < 50; i++ {
		a.Observe(CodeToolExecutionFailed, 1, "tool-\nwith\nnewlines-"+itoa(i))
	}
	r := a.Reasons()[0]
	if len(r.Samples) > maxSamples {
		t.Fatalf("samples must be capped at %d, got %d", maxSamples, len(r.Samples))
	}
	for _, s := range r.Samples {
		if strings.ContainsAny(s, "\n\r\t") {
			t.Fatalf("sample must be sanitized, got %q", s)
		}
	}
}

func TestAssessmentMapIsJSONSerializable(t *testing.T) {
	a := NewAssessment()
	a.Observe(CodeCoverageGap, 3, "endpoint-a", "endpoint-b")
	b, err := json.Marshal(a.Map())
	if err != nil {
		t.Fatalf("assessment map must marshal: %v", err)
	}
	if !strings.Contains(string(b), "coverage_gap") {
		t.Fatalf("expected code in JSON, got %s", b)
	}
}

func TestCoverageLedger(t *testing.T) {
	c := NewCoverage()
	c.Record("https://app/api/login", true, MachineObserved, "")
	c.Record("https://app/api/transfer", false, AgentReported, "blocked by WAF")
	c.Record("https://app/api/transfer", false, MachineObserved, "blocked by WAF")

	if c.TestedCount() != 1 {
		t.Fatalf("expected 1 tested, got %d", c.TestedCount())
	}
	if c.UntestedCount() != 1 {
		t.Fatalf("expected 1 untested, got %d", c.UntestedCount())
	}
	gaps := c.Gaps()
	if len(gaps) != 1 || gaps[0].Surface != "https://app/api/transfer" {
		t.Fatalf("unexpected gaps: %+v", gaps)
	}
	// machine_observed must win over agent_reported.
	if gaps[0].Provenance != MachineObserved {
		t.Fatalf("provenance should upgrade to machine_observed, got %s", gaps[0].Provenance)
	}
	if gaps[0].Observations != 2 {
		t.Fatalf("observations should merge, got %d", gaps[0].Observations)
	}
}

func TestCoverageOnceTestedAlwaysTested(t *testing.T) {
	c := NewCoverage()
	c.Record("surface", false, AgentReported, "")
	c.Record("surface", true, AgentReported, "")
	if c.UntestedCount() != 0 {
		t.Fatalf("a surface tested once must not remain a gap")
	}
}

func TestCoverageUnknownProvenanceIsWeak(t *testing.T) {
	c := NewCoverage()
	c.Record("surface", true, Provenance("bogus"), "")
	if c.Entries()[0].Provenance != AgentReported {
		t.Fatalf("unknown provenance must fold to agent_reported")
	}
}

func TestCoverageMapJSON(t *testing.T) {
	c := NewCoverage()
	c.Record("surface-a", true, MachineObserved, "")
	if _, err := json.Marshal(c.Map()); err != nil {
		t.Fatalf("coverage map must marshal: %v", err)
	}
	if c.Empty() {
		t.Fatalf("ledger with an entry must not be empty")
	}
}

func TestCodeVocabularyIsClosedAndOrdered(t *testing.T) {
	codes := AllCodes()
	if len(codes) == 0 {
		t.Fatalf("expected a populated vocabulary")
	}
	seen := make(map[Code]struct{}, len(codes))
	for _, c := range codes {
		if !c.Valid() {
			t.Fatalf("code %q in AllCodes must be Valid", c)
		}
		if _, dup := seen[c]; dup {
			t.Fatalf("duplicate code %q", c)
		}
		seen[c] = struct{}{}
		if strings.TrimSpace(c.SafeMessage()) == "" {
			t.Fatalf("code %q has no safe message", c)
		}
	}
	if _, ok := seen[CodeRunStalled]; !ok {
		t.Fatalf("run_stalled must be part of the closed vocabulary")
	}
	if !CodeRunStalled.Hard() {
		t.Fatalf("run_stalled must be a hard reason")
	}
	if _, ok := seen[CodeBudgetExhausted]; !ok {
		t.Fatalf("budget_exhausted must be part of the closed vocabulary")
	}
	if !CodeBudgetExhausted.Hard() {
		t.Fatalf("budget_exhausted must be a hard reason")
	}
}
