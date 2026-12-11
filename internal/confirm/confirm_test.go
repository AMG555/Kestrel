package confirm

import (
	"reflect"
	"strings"
	"testing"
)

// fullySupported is a claim with every field the challenger can want.
func fullySupported() *Claim {
	return &Claim{
		ID:            "vuln-1",
		Title:         "/api/login has SQL Injection",
		Severity:      "high",
		Target:        "https://app.example.test/api/login",
		Evidence:      "POST /api/login\nuser=admin' OR 1=1--\nHTTP/1.1 200 OK\n{\"role\":\"admin\"}",
		Reproduction:  "1. POST the payload above. 2. Observe the admin session is returned.",
		Impact:        "Authentication bypass exposes every account.",
		Remediation:   "Use parameterized queries.",
		Confidence:    "high",
		OracleVerdict: OracleVerified,
	}
}

func TestConfirmFullySupportedIsConfirmed(t *testing.T) {
	t.Parallel()
	out := Confirm(fullySupported())
	if out.Verdict != VerdictConfirmed {
		t.Fatalf("verdict = %q, want confirmed (open=%+v)", out.Verdict, out.Open)
	}
	if out.Confidence != ConfidenceHigh {
		t.Fatalf("confidence = %q, want high", out.Confidence)
	}
	if len(out.Open) != 0 {
		t.Fatalf("a fully supported claim left objections open: %+v", out.Open)
	}
	if out.Rounds != 0 {
		t.Fatalf("a claim with no objection should need no rebuttal rounds, got %d", out.Rounds)
	}
	if len(out.Transcript) == 0 || out.Transcript[len(out.Transcript)-1].Kind != "rule" {
		t.Fatalf("transcript did not end with a ruling: %+v", out.Transcript)
	}
}

// The central invariant, matching the asymmetric oracle: the absence of evidence
// is never a refutation.
func TestConfirmSilenceNeverRefutes(t *testing.T) {
	t.Parallel()
	claims := []*Claim{
		{ID: "a", Title: "Guessed", Severity: "high"},
		{ID: "b", Title: "Analysis only", Severity: "medium", Target: "https://x.test/y", Impact: "maybe"},
		{ID: "c", Title: "No repro", Severity: "low", Target: "https://x.test/y", Evidence: "long prose evidence without any raw artifact at all, just a restated conclusion here"},
	}
	for _, c := range claims {
		out := Confirm(c)
		if out.Verdict == VerdictRefuted {
			t.Fatalf("claim %s was refuted by silence, not by a positive signal: %+v", c.ID, out)
		}
		if out.Verdict != VerdictUnresolved {
			t.Fatalf("claim %s verdict = %q, want unresolved", c.ID, out.Verdict)
		}
		if out.Confidence != ConfidenceLow {
			t.Fatalf("claim %s confidence = %q, want low", c.ID, out.Confidence)
		}
		if !hasBlocking(out.Open) {
			t.Fatalf("claim %s was unresolved with no blocking objection: %+v", c.ID, out.Open)
		}
	}
}

func hasBlocking(objections []Objection) bool {
	for _, o := range objections {
		if o.Blocking() {
			return true
		}
	}
	return false
}

func TestConfirmOracleRefutationIsFatal(t *testing.T) {
	t.Parallel()
	claim := fullySupported()
	claim.OracleVerdict = OracleRefuted
	out := Confirm(claim)
	if out.Verdict != VerdictRefuted {
		t.Fatalf("a positive oracle refutation must refute the claim, got %q (%+v)", out.Verdict, out.Reasons)
	}
	if !out.Refuted() {
		t.Fatal("Outcome.Refuted disagrees with the verdict")
	}
	if out.Confidence != ConfidenceHigh {
		t.Fatalf("a decisive refutation is high-confidence, got %q", out.Confidence)
	}
}

func TestConfirmMinorGapsCapConfidenceNotVerdict(t *testing.T) {
	t.Parallel()
	claim := fullySupported()
	claim.Impact = ""
	claim.Remediation = ""
	out := Confirm(claim)
	if out.Verdict != VerdictConfirmed {
		t.Fatalf("two minor gaps should still confirm, got %q (%+v)", out.Verdict, out.Open)
	}
	if out.Confidence != ConfidenceMedium {
		t.Fatalf("two minor gaps should cap confidence at medium, got %q", out.Confidence)
	}
	if len(out.Open) != 2 {
		t.Fatalf("open objections = %d, want 2 (%+v)", len(out.Open), out.Open)
	}

	// More than two minor gaps drop to low confidence but stay confirmed.
	claim.Confidence = ""
	claim.Severity = "sev:critical"
	claim.OracleVerdict = OracleInconclusive
	out = Confirm(claim)
	if out.Verdict != VerdictConfirmed {
		t.Fatalf("minor gaps must not unseat a demonstrated claim, got %q", out.Verdict)
	}
	if out.Confidence != ConfidenceLow {
		t.Fatalf("three or more minor gaps should be low confidence, got %q", out.Confidence)
	}
}

func TestConfirmThinEvidenceIsRefutedByARawArtifact(t *testing.T) {
	t.Parallel()
	// Prose-only evidence raises the thin-evidence objection.
	thin := fullySupported()
	thin.Evidence = "the parameter appears injectable"
	thin.Confidence = "medium"
	outThin := Confirm(thin)
	if !hasCode(outThin.Open, ObjectionThinEvidence) && !hasResolved(outThin.Resolved, ObjectionThinEvidence) {
		t.Fatalf("thin prose evidence raised no thin-evidence objection: %+v", outThin)
	}

	// Raw evidence does not: the objection is never raised.
	full := Confirm(fullySupported())
	for _, o := range full.Open {
		if o.Code == ObjectionThinEvidence {
			t.Fatalf("raw evidence was called thin: %+v", o)
		}
	}
}

func TestConfirmUnverifiedIsRefutedWhenOracleVerified(t *testing.T) {
	t.Parallel()
	claim := fullySupported()
	claim.OracleVerdict = OracleInconclusive
	out := Confirm(claim)
	if !hasCode(out.Open, ObjectionUnverified) {
		t.Fatalf("an unverified claim left no unverified objection open: %+v", out.Open)
	}
}

func hasCode(objections []Objection, code ObjectionCode) bool {
	for _, o := range objections {
		if o.Code == code {
			return true
		}
	}
	return false
}

func hasResolved(codes []ObjectionCode, code ObjectionCode) bool {
	for _, c := range codes {
		if c == code {
			return true
		}
	}
	return false
}

func TestNegotiateIsDeterministic(t *testing.T) {
	t.Parallel()
	claim := fullySupported()
	claim.Impact = ""
	claim.OracleVerdict = OracleInconclusive
	first := Negotiate(claim, RecordedClaimant{}, ShapeChallenger{}, Limits{})
	second := Negotiate(claim, RecordedClaimant{}, ShapeChallenger{}, Limits{})
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("negotiation is not deterministic:\n%+v\n%+v", first, second)
	}
}

func TestNegotiateNilClaimFailsClosed(t *testing.T) {
	t.Parallel()
	out := Negotiate(nil, nil, nil, Limits{})
	if out.Verdict != VerdictUnresolved || out.Confidence != ConfidenceLow {
		t.Fatalf("a nil claim should be unresolved/low, got %q/%q", out.Verdict, out.Confidence)
	}
	if len(out.Reasons) == 0 {
		t.Fatal("a nil claim should explain itself")
	}
}

// A model-backed claimant can use the same protocol; a decisive refutation it
// cannot answer still refutes, and its refusal to concede a blocking gap still
// only yields unresolved.
type stubClaimant struct {
	refute map[ObjectionCode]string
}

func (stubClaimant) Name() string { return "stub-claimant" }
func (stubClaimant) Board(*Claim) Proposal {
	return Proposal{Summary: "stub", Support: []string{"a fact"}}
}
func (s stubClaimant) Answer(_ *Claim, objs []Objection) Rebuttal {
	r := Rebuttal{Summary: "stub answer", Refuted: map[ObjectionCode]string{}}
	for _, o := range objs {
		if why, ok := s.refute[o.Code]; ok {
			r.Refuted[o.Code] = why
		}
	}
	return r
}

type stubChallenger struct{ objections []Objection }

func (stubChallenger) Name() string                           { return "stub-challenger" }
func (s stubChallenger) Examine(*Claim, Proposal) []Objection { return s.objections }
func (stubChallenger) Reconsider(_ *Claim, _ Proposal, standing []Objection, _ Rebuttal) []Objection {
	return standing
}

func TestNegotiateWithAgentBackedParties(t *testing.T) {
	t.Parallel()

	// A claimant that can answer an unverified objection turns a would-be
	// unresolved claim into a confirmed one.
	unverified := []Objection{{Code: ObjectionUnverified, Detail: "no signal"}}
	out := Negotiate(&Claim{ID: "x"}, stubClaimant{refute: map[ObjectionCode]string{ObjectionUnverified: "we ran the oracle"}}, stubChallenger{objections: unverified}, Limits{})
	if out.Verdict != VerdictConfirmed || out.Confidence != ConfidenceHigh {
		t.Fatalf("an answered objection should confirm, got %q/%q (%+v)", out.Verdict, out.Confidence, out.Open)
	}

	// A blocking objection the claimant cannot answer stays unresolved.
	blocking := []Objection{{Code: ObjectionNoEvidence, Detail: "nothing recorded"}}
	out = Negotiate(&Claim{ID: "y"}, stubClaimant{}, stubChallenger{objections: blocking}, Limits{})
	if out.Verdict != VerdictUnresolved {
		t.Fatalf("an unanswered blocking objection must be unresolved, got %q", out.Verdict)
	}

	// A fatal objection is refused even if the claimant claims to answer it:
	// the ruling is the arbiter, and silence never refutes — but a positive
	// refutation the claimant tries to wave away still refutes.
	fatal := []Objection{{Code: ObjectionRefutedByOracle, Detail: "oracle refuted"}}
	out = Negotiate(&Claim{ID: "z"}, stubClaimant{refute: map[ObjectionCode]string{ObjectionRefutedByOracle: "trust me"}}, stubChallenger{objections: fatal}, Limits{})
	if out.Verdict != VerdictRefuted {
		t.Fatalf("a fatal objection must refute, got %q", out.Verdict)
	}
}

func TestNegotiateRespectsMaxRounds(t *testing.T) {
	t.Parallel()
	// A challenger that keeps the same objection standing cannot spin forever.
	out := Negotiate(&Claim{ID: "loop"}, stubClaimant{}, stubChallenger{objections: []Objection{{Code: ObjectionNoEvidence, Detail: "x"}}}, Limits{MaxRounds: 2})
	if out.Rounds > 2 {
		t.Fatalf("negotiation ran %d rounds, want at most 2", out.Rounds)
	}
}

func TestValidVerdict(t *testing.T) {
	t.Parallel()
	for _, v := range []Verdict{VerdictConfirmed, VerdictRefuted, VerdictUnresolved} {
		if !ValidVerdict(v) {
			t.Fatalf("ValidVerdict(%q) = false", v)
		}
	}
	if ValidVerdict("maybe") || ValidVerdict("") {
		t.Fatal("ValidVerdict accepted an out-of-vocabulary verdict")
	}
}

func TestClaimString(t *testing.T) {
	t.Parallel()
	var nilClaim *Claim
	if got := nilClaim.String(); got != "<nil>" {
		t.Fatalf("nil claim String = %q", got)
	}
	c := &Claim{ID: "id-1", Title: "T"}
	if got := c.String(); !strings.Contains(got, "id-1") || !strings.Contains(got, "T") {
		t.Fatalf("claim String = %q", got)
	}
}
