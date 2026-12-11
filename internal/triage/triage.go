// Package triage is a cheap, deterministic, non-LLM scorer that attaches a
// labeled heuristic to each finding: how likely it is to be a false positive,
// and how urgent it is relative to the rest of the report.
//
// It exists as a different cost/latency point from the LLM judge. It is not a
// detector and it makes no claim of completeness; it reads only the finding's
// own recorded shape (does it carry evidence, reproduction steps, a CVSS score,
// a remediation, a verification verdict) and produces a bounded 0-100 score with
// the reasons that moved it, so a reader can audit the arithmetic.
//
// Two properties are deliberate and load-bearing:
//
//   - It never changes a finding's severity, status or confidence, and it never
//     removes a finding from a report. A likely false positive is *labeled*,
//     never suppressed: only an explicit operator decision may suppress a
//     finding, and even then it is still exported.
//   - It fails open. Every signal is optional; a missing or unreadable field
//     contributes nothing rather than an error. A zero-value policy scores
//     nothing, so an unconfigured build behaves exactly as before.
//
// Everything here is a pure function of the finding's recorded fields, so the
// same input always produces the same score and it is trivially testable.
package triage

import (
	"strings"

	"kestrel/internal/config"
)

// Labels are the closed vocabulary of triage labels. A finding whose score does
// not clear the likely-false-positive threshold and is not otherwise supported
// is "needs-review" — the honest default, never a silent pass.
const (
	LabelLikelyFalsePositive = "likely-false-positive"
	LabelNeedsReview         = "needs-review"
	LabelSupported           = "supported"
)

// DefaultFPLikelyAt is the false-positive likelihood at or above which a finding
// is labeled likely-false-positive. It is deliberately high: a cheap heuristic
// must not casually mark real findings as noise.
const DefaultFPLikelyAt = 70

// Policy is the closed, deterministic triage policy. A zero-value Policy is
// inert: Assess returns an unlabeled assessment and nothing is rendered.
type Policy struct {
	// Enabled gates every annotation.
	Enabled bool
	// FPLikelyAt is the false-positive likelihood (0-100) at or above which a
	// finding is labeled likely-false-positive. 0 uses DefaultFPLikelyAt.
	FPLikelyAt int
}

// EnabledEffective reports whether the policy annotates.
func (p Policy) EnabledEffective() bool { return p.Enabled }

func (p Policy) threshold() int {
	if p.FPLikelyAt <= 0 || p.FPLikelyAt > 100 {
		return DefaultFPLikelyAt
	}
	return p.FPLikelyAt
}

// FromConfig builds a policy from configuration. Triage is opt-in: it is a new
// heuristic annotation, so an existing deployment keeps its exact reports until
// the operator turns it on.
func FromConfig(c config.FindingScoringConfig) Policy {
	return Policy{
		Enabled:    c.EnabledEffective(),
		FPLikelyAt: c.FPLikelyAtEffective(),
	}
}

// Signals is the finding shape the scorer reads. Every field is optional; a
// zero Signals scores as an unsupported, evidence-free finding.
type Signals struct {
	Severity        string
	Status          string
	HasEvidence     bool
	EvidenceRunes   int
	HasReproduction bool
	HasCVSS         bool
	HasRemediation  bool
	// Verdict is the non-LLM oracle verdict ("verified", "refuted",
	// "inconclusive", or empty when unverified).
	Verdict string
	// DuplicateCount is how many other findings share this finding's fingerprint.
	DuplicateCount int
	// Unrated is true when the finding carries no severity rating.
	Unrated bool
	// Stale is the decay signal: the evidence has not changed in a long time.
	Stale bool
}

// Assessment is the scorer's output for one finding.
type Assessment struct {
	// FPLikelihood is 0-100: how much the recorded shape looks like a false
	// positive. It is a labeled heuristic, not a probability.
	FPLikelihood int
	// Priority is 0-100: relative urgency, from severity adjusted by verification,
	// false-positive likelihood and staleness. Higher is more urgent.
	Priority int
	// Label is one of the closed label vocabulary, or empty when the policy is
	// disabled.
	Label string
	// Reasons are the human-readable contributions, in evaluation order.
	Reasons []string
}

// Annotates reports whether the assessment carries a label (policy enabled).
func (a Assessment) Annotates() bool { return a.Label != "" }

// Assess scores one finding. It never fails and never panics: every signal is
// optional and contributes only when present.
func (p Policy) Assess(s Signals) Assessment {
	if !p.Enabled {
		return Assessment{}
	}

	fp := 0
	var reasons []string
	add := func(delta int, why string) {
		if delta == 0 {
			return
		}
		fp += delta
		reasons = append(reasons, why)
	}

	verified := strings.EqualFold(strings.TrimSpace(s.Verdict), "verified")
	switch strings.ToLower(strings.TrimSpace(s.Verdict)) {
	case "verified":
		add(-45, "proven by a non-LLM oracle")
	case "refuted":
		add(40, "a non-LLM oracle refuted the finding")
	}

	if !s.HasEvidence || s.EvidenceRunes == 0 {
		add(35, "no evidence recorded")
	} else if s.EvidenceRunes < 40 {
		add(15, "very little evidence recorded")
	}
	if !s.HasReproduction {
		add(25, "no reproduction steps recorded")
	}
	if !s.HasCVSS {
		add(15, "no CVSS score recorded")
	}
	if s.Unrated {
		add(10, "severity is unrated")
	}
	if s.DuplicateCount > 0 {
		add(20, "repeats an existing finding fingerprint")
	}
	if s.HasRemediation {
		add(-10, "includes a remediation")
	}
	if strings.EqualFold(strings.TrimSpace(s.Status), "confirmed") {
		add(-10, "status is confirmed")
	}

	if fp < 0 {
		fp = 0
	}
	if fp > 100 {
		fp = 100
	}

	priority := severityPriority(s.Severity)
	if verified {
		priority += 15
	}
	priority -= fp / 3
	if s.Stale {
		priority -= 10
	}
	if priority < 0 {
		priority = 0
	}
	if priority > 100 {
		priority = 100
	}

	label := LabelNeedsReview
	switch {
	case fp >= p.threshold():
		label = LabelLikelyFalsePositive
	case verified || fp <= 25:
		label = LabelSupported
	}

	return Assessment{FPLikelihood: fp, Priority: priority, Label: label, Reasons: reasons}
}

// severityPriority maps a severity to its base urgency.
func severityPriority(severity string) int {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical":
		return 100
	case "high":
		return 75
	case "medium":
		return 50
	case "low":
		return 25
	case "info", "informational":
		return 10
	default:
		return 0
	}
}

// Tally counts assessments per label, for a report summary line. Disabled
// assessments (empty label) are not counted.
func Tally(assessments []Assessment) map[string]int {
	out := make(map[string]int)
	for _, a := range assessments {
		if a.Label == "" {
			continue
		}
		out[a.Label]++
	}
	return out
}
