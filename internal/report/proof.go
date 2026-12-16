package report

import "strings"

// ProofStrength says how strongly a finding is backed, in one word a reader can
// act on. Severity says what would happen if the issue were real; proof says how
// much of the report you should trust before re-testing it yourself.
//
// The levels are deliberately narrow and computed from stored facts, never from
// the agent's prose:
//
//   - reported — the record exists, but no content-addressed artifact is bound
//     to it. Treat it as a lead.
//   - captured — at least one bound artifact's SHA-256 still matches its bytes,
//     so the evidence in the report is the evidence that was recorded.
//   - verified — a non-LLM oracle re-ran the finding; see Verdict for whether it
//     reproduced, was refuted, or was inconclusive.
//
// A captured artifact whose hash no longer matches is not counted; a report says
// how many were discounted rather than quietly promoting the finding.
type ProofStrength struct {
	Level      string `json:"level"`
	Captures   int    `json:"captures,omitempty"`
	Discounted int    `json:"discounted,omitempty"`
}

// Proof levels, in increasing strength.
const (
	ProofReported = "reported"
	ProofCaptured = "captured"
	ProofVerified = "verified"
)

// ProofStrengthOf derives the level from what the document already knows: the
// verification verdict and the bound artifacts with their re-checked hashes.
// It does not read the vulnerability's free-text evidence, because a quote in a
// description is a claim, not a capture.
func ProofStrengthOf(verdict string, artifacts []EvidenceArtifact) *ProofStrength {
	p := &ProofStrength{Level: ProofReported}
	for _, a := range artifacts {
		if a.Verified && strings.TrimSpace(a.SHA256) != "" {
			p.Captures++
		} else {
			p.Discounted++
		}
	}
	if p.Captures > 0 {
		p.Level = ProofCaptured
	}
	if strings.EqualFold(strings.TrimSpace(verdict), "verified") {
		p.Level = ProofVerified
	}
	return p
}
