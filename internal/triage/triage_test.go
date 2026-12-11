package triage

import (
	"testing"

	"kestrel/internal/config"
)

func TestDisabledPolicyIsInert(t *testing.T) {
	t.Parallel()
	var p Policy
	a := p.Assess(Signals{Severity: "critical"})
	if a.Annotates() || a.Label != "" || a.FPLikelihood != 0 || a.Priority != 0 || a.Reasons != nil {
		t.Fatalf("a disabled policy must score nothing, got %+v", a)
	}
}

func TestFromConfigOptIn(t *testing.T) {
	t.Parallel()
	if FromConfig(config.FindingScoringConfig{}).EnabledEffective() {
		t.Fatal("scoring must be off unless explicitly enabled")
	}
	on := true
	p := FromConfig(config.FindingScoringConfig{Enabled: &on, FPLikelyAt: 60})
	if !p.EnabledEffective() || p.threshold() != 60 {
		t.Fatalf("policy not built from config: %+v", p)
	}
	if FromConfig(config.FindingScoringConfig{Enabled: &on, FPLikelyAt: 500}).threshold() != DefaultFPLikelyAt {
		t.Fatal("an out-of-range threshold must fall back to the default")
	}
}

func TestAssessRewardsEvidenceAndRefutesBare(t *testing.T) {
	t.Parallel()
	p := Policy{Enabled: true}

	bare := p.Assess(Signals{Severity: "high"})
	if bare.FPLikelihood < DefaultFPLikelyAt {
		t.Fatalf("an evidence-free finding should look like a false positive, got %d", bare.FPLikelihood)
	}
	if bare.Label != LabelLikelyFalsePositive {
		t.Fatalf("bare finding label = %q, want %q", bare.Label, LabelLikelyFalsePositive)
	}

	rich := p.Assess(Signals{
		Severity: "critical", Status: "confirmed",
		HasEvidence: true, EvidenceRunes: 500,
		HasReproduction: true, HasCVSS: true, HasRemediation: true,
		Verdict: "verified",
	})
	if rich.FPLikelihood != 0 {
		t.Fatalf("a fully supported, verified finding should score 0, got %d", rich.FPLikelihood)
	}
	if rich.Label != LabelSupported {
		t.Fatalf("rich finding label = %q, want %q", rich.Label, LabelSupported)
	}
	if rich.Priority != 100 {
		t.Fatalf("verified critical priority = %d, want 100", rich.Priority)
	}
}

func TestAssessVerdicts(t *testing.T) {
	t.Parallel()
	p := Policy{Enabled: true}

	refuted := p.Assess(Signals{Severity: "medium", HasEvidence: true, EvidenceRunes: 100, Verdict: "refuted"})
	if refuted.Label != LabelLikelyFalsePositive {
		t.Fatalf("a refuted finding must be labeled likely-false-positive, got %q (%d)", refuted.Label, refuted.FPLikelihood)
	}
	// The refutation reason is recorded so the label is auditable.
	found := false
	for _, r := range refuted.Reasons {
		if r == "a non-LLM oracle refuted the finding" {
			found = true
		}
	}
	if !found {
		t.Fatalf("refutation reason missing: %v", refuted.Reasons)
	}

	needsReview := p.Assess(Signals{Severity: "medium", HasEvidence: true, EvidenceRunes: 100})
	if needsReview.Label != LabelNeedsReview {
		t.Fatalf("a middling finding should need review, got %q (%d)", needsReview.Label, needsReview.FPLikelihood)
	}
}

func TestAssessFailOpenOnZeroSignals(t *testing.T) {
	t.Parallel()
	p := Policy{Enabled: true}
	a := p.Assess(Signals{})
	// Zero signals is a fully unsupported finding: scored, not errored, and never
	// a panic.
	if a.FPLikelihood <= 0 || a.Label == "" {
		t.Fatalf("zero signals must be scored, got %+v", a)
	}
}

func TestTallyCountsLabels(t *testing.T) {
	t.Parallel()
	got := Tally([]Assessment{
		{Label: LabelLikelyFalsePositive}, {Label: LabelLikelyFalsePositive},
		{Label: LabelNeedsReview}, {Label: LabelSupported}, {},
	})
	if got[LabelLikelyFalsePositive] != 2 || got[LabelNeedsReview] != 1 || got[LabelSupported] != 1 {
		t.Fatalf("tally = %v", got)
	}
	if _, ok := got[""]; ok {
		t.Fatal("unlabeled assessments must not be counted")
	}
}

func TestAssessIsDeterministic(t *testing.T) {
	t.Parallel()
	p := Policy{Enabled: true}
	s := Signals{Severity: "low", HasEvidence: true, EvidenceRunes: 10, DuplicateCount: 2, Unrated: true}
	first := p.Assess(s)
	for i := 0; i < 5; i++ {
		again := p.Assess(s)
		if again.FPLikelihood != first.FPLikelihood || again.Priority != first.Priority || again.Label != first.Label {
			t.Fatalf("non-deterministic scoring: %+v vs %+v", first, again)
		}
	}
}
