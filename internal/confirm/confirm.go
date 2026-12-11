// Package confirm implements a confirmation/negotiation agent. A claimant
// states what a recorded finding asserts, an adversarial challenger objects from
// the finding's recorded shape, and a deterministic ruling resolves the exchange
// into a closed verdict plus an auditable transcript.
//
// The ruling is asymmetric, exactly like the non-LLM verification oracle it
// complements: a positive, decisive refutation is required for VerdictRefuted,
// while the mere absence of evidence is an evidentiary gap that can only cap the
// outcome at VerdictUnresolved. Silence never refutes. Nothing here mutates a
// finding, changes its severity, or removes it from a report — the outcome is a
// second opinion, and it is a pure function of the claim and the parties.
//
// The default parties are deterministic and read only the claim's recorded
// fields, so the common path needs no model and no network. The interfaces let a
// model-backed agent argue the same protocol, while the protocol itself stays
// the shared, auditable arbiter of the verdict.
package confirm

import (
	"sort"
	"strings"
	"unicode/utf8"
)

// Verdict is the closed three-way outcome of a negotiation.
type Verdict string

const (
	// VerdictConfirmed means the claim survived every standing objection: it
	// has at least a target and a demonstrated basis, and no decisive
	// refutation was recorded.
	VerdictConfirmed Verdict = "confirmed"
	// VerdictRefuted means a positive, decisive refutation was recorded (for
	// example the oracle observed the exploit is not specific to the claim).
	VerdictRefuted Verdict = "refuted"
	// VerdictUnresolved means the claim is neither demonstrated nor refuted:
	// one or more blocking gaps remain. Absence of evidence lands here, never
	// in VerdictRefuted.
	VerdictUnresolved Verdict = "unresolved"
)

// Confidence is the closed confidence band on the verdict itself.
type Confidence string

const (
	ConfidenceLow    Confidence = "low"
	ConfidenceMedium Confidence = "medium"
	ConfidenceHigh   Confidence = "high"
)

// ValidVerdict reports whether v is in the closed verdict vocabulary.
func ValidVerdict(v Verdict) bool {
	switch v {
	case VerdictConfirmed, VerdictRefuted, VerdictUnresolved:
		return true
	default:
		return false
	}
}

// OracleVerdict mirrors the closed vocabulary of internal/verify so a claim can
// carry the non-LLM oracle's outcome without importing it.
type OracleVerdict string

const (
	OracleNone         OracleVerdict = ""
	OracleVerified     OracleVerdict = "verified"
	OracleRefuted      OracleVerdict = "refuted"
	OracleInconclusive OracleVerdict = "inconclusive"
)

// Claim is the proposition under negotiation. Every field is read-only input;
// the negotiation never writes back.
type Claim struct {
	ID            string        `json:"id,omitempty"`
	Title         string        `json:"title,omitempty"`
	Severity      string        `json:"severity,omitempty"`
	Target        string        `json:"target,omitempty"`
	Evidence      string        `json:"evidence,omitempty"`
	Reproduction  string        `json:"reproduction,omitempty"`
	Impact        string        `json:"impact,omitempty"`
	Remediation   string        `json:"remediation,omitempty"`
	Confidence    string        `json:"confidence,omitempty"`
	OracleVerdict OracleVerdict `json:"oracle_verdict,omitempty"`
}

// String is a short, log-safe identity for the claim.
func (c *Claim) String() string {
	if c == nil {
		return "<nil>"
	}
	id := strings.TrimSpace(c.ID)
	title := strings.TrimSpace(c.Title)
	switch {
	case id != "" && title != "":
		return id + " (" + title + ")"
	case id != "":
		return id
	case title != "":
		return title
	default:
		return "<claim>"
	}
}

// ObjectionCode is the closed vocabulary of objections a challenger may raise.
type ObjectionCode string

const (
	// Blocking gaps: the claim cannot be confirmed while one stands.
	ObjectionNoTarget       ObjectionCode = "no-target"
	ObjectionNoEvidence     ObjectionCode = "no-evidence"
	ObjectionNoReproduction ObjectionCode = "no-reproduction"

	// Minor gaps: they cap confidence but do not, on their own, block
	// confirmation.
	ObjectionThinEvidence         ObjectionCode = "thin-evidence"
	ObjectionUnverified           ObjectionCode = "unverified"
	ObjectionUnratedSeverity      ObjectionCode = "unrated-severity"
	ObjectionOverstatedConfidence ObjectionCode = "overstated-confidence"
	ObjectionNoImpact             ObjectionCode = "no-impact"
	ObjectionNoRemediation        ObjectionCode = "no-remediation"

	// A decisive, positive refutation. It is fatal: no recorded fact answers it.
	ObjectionRefutedByOracle ObjectionCode = "refuted-by-oracle"
)

// fatalCodes are positive refutations: a claim carrying one cannot be
// confirmed, and its standing presence yields VerdictRefuted.
var fatalCodes = map[ObjectionCode]bool{
	ObjectionRefutedByOracle: true,
}

// blockingCodes prevent confirmation while they stand, but never by themselves
// amount to a refutation.
var blockingCodes = map[ObjectionCode]bool{
	ObjectionNoTarget:       true,
	ObjectionNoEvidence:     true,
	ObjectionNoReproduction: true,
}

// Objection is one challenger objection against a claim.
type Objection struct {
	Code   ObjectionCode `json:"code"`
	Detail string        `json:"detail"`
}

// Fatal reports whether the objection is a decisive, positive refutation.
func (o Objection) Fatal() bool { return fatalCodes[o.Code] }

// Blocking reports whether the objection prevents confirmation while it stands.
func (o Objection) Blocking() bool { return blockingCodes[o.Code] }

// Proposal is the claimant's statement of what the claim asserts and rests on.
type Proposal struct {
	Summary string   `json:"summary"`
	Support []string `json:"support,omitempty"`
}

// Rebuttal is the claimant's answer to a set of objections: the codes it
// refutes, each with the recorded fact that answers it, and the codes it
// concedes.
type Rebuttal struct {
	Summary  string                   `json:"summary"`
	Refuted  map[ObjectionCode]string `json:"refuted,omitempty"`
	Conceded []ObjectionCode          `json:"conceded,omitempty"`
}

// Turn is one entry in the negotiation transcript.
type Turn struct {
	Round   int             `json:"round"`
	Party   string          `json:"party"`
	Kind    string          `json:"kind"`
	Summary string          `json:"summary"`
	Codes   []ObjectionCode `json:"codes,omitempty"`
}

// Outcome is the result of a negotiation.
type Outcome struct {
	Verdict    Verdict         `json:"verdict"`
	Confidence Confidence      `json:"confidence"`
	Rounds     int             `json:"rounds"`
	Transcript []Turn          `json:"transcript,omitempty"`
	Resolved   []ObjectionCode `json:"resolved,omitempty"`
	Open       []Objection     `json:"open,omitempty"`
	Reasons    []string        `json:"reasons,omitempty"`
}

// Refuted reports whether the negotiation ended in a refutation.
func (o Outcome) Refuted() bool { return o.Verdict == VerdictRefuted }

// Claimant states a claim and answers objections. The deterministic
// RecordedClaimant is the default; a model-backed agent implements the same
// three methods.
type Claimant interface {
	// Name identifies the party in the transcript.
	Name() string
	// Board states what the claim asserts and the recorded facts it rests on.
	Board(claim *Claim) Proposal
	// Answer responds to the standing objections, refuting the ones a recorded
	// fact answers and conceding the rest.
	Answer(claim *Claim, objections []Objection) Rebuttal
}

// Challenger examines a claim and raises coded objections. The deterministic
// ShapeChallenger is the default.
type Challenger interface {
	// Name identifies the party in the transcript.
	Name() string
	// Examine raises the objections the claim's recorded shape invites.
	Examine(claim *Claim, proposal Proposal) []Objection
	// Reconsider reviews the objections still standing after a rebuttal and
	// withdraws any it now accepts. Returning the same set is a valid no-op.
	Reconsider(claim *Claim, proposal Proposal, standing []Objection, rebuttal Rebuttal) []Objection
}

// Limits bounds a negotiation.
type Limits struct {
	// MaxRounds caps the answer/reconsider exchanges. Zero uses the default.
	MaxRounds int
}

// DefaultMaxRounds bounds a negotiation when no limit is given.
const DefaultMaxRounds = 3

// Negotiate runs the confirmation protocol and returns the outcome. It is a
// pure function of the claim and the parties: the same inputs always produce the
// same transcript and verdict.
func Negotiate(claim *Claim, claimant Claimant, challenger Challenger, limits Limits) Outcome {
	if claim == nil {
		return Outcome{
			Verdict:    VerdictUnresolved,
			Confidence: ConfidenceLow,
			Reasons:    []string{"no claim was supplied to negotiate"},
		}
	}
	if claimant == nil {
		claimant = RecordedClaimant{}
	}
	if challenger == nil {
		challenger = ShapeChallenger{}
	}
	maxRounds := limits.MaxRounds
	if maxRounds <= 0 {
		maxRounds = DefaultMaxRounds
	}

	out := Outcome{}
	proposal := claimant.Board(claim)
	out.Transcript = append(out.Transcript, Turn{
		Round: 0, Party: claimant.Name(), Kind: "assert", Summary: proposal.Summary,
	})

	standing := challenger.Examine(claim, proposal)
	if len(standing) > 0 {
		out.Transcript = append(out.Transcript, objectTurn(1, challenger.Name(), "object", standing))
	}

	for round := 1; round <= maxRounds && len(standing) > 0; round++ {
		rebuttal := claimant.Answer(claim, standing)
		out.Transcript = append(out.Transcript, Turn{
			Round:   round,
			Party:   claimant.Name(),
			Kind:    "answer",
			Summary: rebuttal.Summary,
			Codes:   sortedCodes(rebuttal.Refuted),
		})

		next := make([]Objection, 0, len(standing))
		for _, o := range standing {
			// The ruling owns the fatal codes: a party cannot retire a
			// decisive, positive refutation by asserting it is answered.
			if _, ok := rebuttal.Refuted[o.Code]; ok && !o.Fatal() {
				out.Resolved = appendUniqueCode(out.Resolved, o.Code)
				continue
			}
			next = append(next, o)
		}
		next = challenger.Reconsider(claim, proposal, next, rebuttal)
		out.Rounds = round

		progressed := len(next) < len(standing)
		standing = next
		if !progressed {
			break
		}
		if len(standing) > 0 {
			out.Transcript = append(out.Transcript, objectTurn(round+1, challenger.Name(), "object", standing))
		}
	}

	out.Open = standing
	out.Verdict, out.Confidence, out.Reasons = rule(standing, out.Resolved)
	out.Transcript = append(out.Transcript, Turn{
		Round:   out.Rounds,
		Party:   "ruling",
		Kind:    "rule",
		Summary: string(out.Verdict) + " (" + string(out.Confidence) + ")",
	})
	return out
}

// Confirm runs the default deterministic negotiation over a claim.
func Confirm(claim *Claim) Outcome {
	return Negotiate(claim, RecordedClaimant{}, ShapeChallenger{}, Limits{})
}

// rule turns the standing objections into a verdict, a confidence band and the
// ordered reasons. It is the single arbiter of the protocol: parties advise, the
// ruling decides.
func rule(standing []Objection, resolved []ObjectionCode) (verdict Verdict, confidence Confidence, reasons []string) {
	var fatal, blocking, minor []Objection
	for _, o := range standing {
		switch {
		case o.Fatal():
			fatal = append(fatal, o)
		case o.Blocking():
			blocking = append(blocking, o)
		default:
			minor = append(minor, o)
		}
	}

	switch {
	case len(fatal) > 0:
		for _, o := range fatal {
			reasons = append(reasons, "refuted: "+string(o.Code)+" — "+o.Detail)
		}
		return VerdictRefuted, ConfidenceHigh, reasons
	case len(blocking) > 0:
		for _, o := range blocking {
			reasons = append(reasons, "unresolved: "+string(o.Code)+" — "+o.Detail)
		}
		return VerdictUnresolved, ConfidenceLow, reasons
	default:
		switch n := len(minor); {
		case n == 0:
			confidence = ConfidenceHigh
			reasons = append(reasons, "confirmed on the recorded evidence with no open objection")
		case n <= 2:
			confidence = ConfidenceMedium
		default:
			confidence = ConfidenceLow
		}
		reasons = append(reasons, "confirmed with "+itoa(len(minor))+" minor gap(s): "+joinCodes(minor))
		if len(resolved) > 0 {
			reasons = append(reasons, "resolved in negotiation: "+joinCodeValues(resolved))
		}
		return VerdictConfirmed, confidence, reasons
	}
}

// ShapeChallenger is the deterministic default challenger: it reads the claim's
// recorded shape and raises one objection per missing or weak field.
type ShapeChallenger struct{}

// Name implements Challenger.
func (ShapeChallenger) Name() string { return "challenger" }

// Examine implements Challenger.
func (ShapeChallenger) Examine(claim *Claim, _ Proposal) []Objection {
	if claim == nil {
		return []Objection{{Code: ObjectionNoEvidence, Detail: "there is no claim to examine"}}
	}
	var out []Objection
	add := func(code ObjectionCode, detail string) {
		out = append(out, Objection{Code: code, Detail: detail})
	}

	if strings.TrimSpace(claim.Target) == "" {
		add(ObjectionNoTarget, "no target was recorded, so the claim names nothing to reproduce against")
	}
	evidence := strings.TrimSpace(claim.Evidence)
	repro := strings.TrimSpace(claim.Reproduction)
	switch {
	case evidence == "":
		add(ObjectionNoEvidence, "no evidence was recorded; an assertion without a recorded observation is not yet demonstrated")
	case !hasRawArtifact(evidence) && utf8.RuneCountInString(evidence) < thinEvidenceRunes:
		add(ObjectionThinEvidence, "the recorded evidence carries no raw request/response, command or output")
	}
	if repro == "" {
		add(ObjectionNoReproduction, "no reproduction was recorded, so the claim cannot be replayed")
	}

	switch claim.OracleVerdict {
	case OracleRefuted:
		add(ObjectionRefutedByOracle, "the verification oracle observed that the signal is not specific to the claim")
	case OracleVerified, OracleInconclusive, OracleNone:
		// anything but a positive refutation is not fatal.
	}
	if claim.OracleVerdict != OracleVerified {
		add(ObjectionUnverified, "no positive oracle signal has been recorded for this claim")
	}
	if !validSeverity(strings.ToLower(strings.TrimSpace(claim.Severity))) {
		add(ObjectionUnratedSeverity, "the severity is outside the rated vocabulary (critical, high, medium, low, info)")
	}
	if strings.EqualFold(strings.TrimSpace(claim.Confidence), "high") && evidence == "" && repro == "" {
		add(ObjectionOverstatedConfidence, "the claim asserts high confidence but records neither evidence nor a reproduction")
	}
	if strings.TrimSpace(claim.Impact) == "" {
		add(ObjectionNoImpact, "no impact was stated")
	}
	if strings.TrimSpace(claim.Remediation) == "" {
		add(ObjectionNoRemediation, "no remediation was suggested")
	}
	return out
}

// Reconsider implements Challenger. The shape challenger does not withdraw an
// objection on its own — a standing gap stays standing — so a second round is
// only productive when a claimant can answer it.
func (ShapeChallenger) Reconsider(_ *Claim, _ Proposal, standing []Objection, _ Rebuttal) []Objection {
	return standing
}

// RecordedClaimant is the deterministic default claimant: it refutes an
// objection only when the claim records the fact that answers it, and concedes
// everything else.
type RecordedClaimant struct{}

// Name implements Claimant.
func (RecordedClaimant) Name() string { return "claimant" }

// Board implements Claimant.
func (RecordedClaimant) Board(claim *Claim) Proposal {
	if claim == nil {
		return Proposal{Summary: "no claim"}
	}
	var support []string
	if strings.TrimSpace(claim.Target) != "" {
		support = append(support, "target: "+strings.TrimSpace(claim.Target))
	}
	if strings.TrimSpace(claim.Evidence) != "" {
		support = append(support, "evidence recorded")
	}
	if strings.TrimSpace(claim.Reproduction) != "" {
		support = append(support, "reproduction recorded")
	}
	if claim.OracleVerdict != OracleNone {
		support = append(support, "oracle verdict: "+string(claim.OracleVerdict))
	}
	summary := "claiming " + claim.String()
	if len(support) == 0 {
		summary += " with no recorded support"
	}
	return Proposal{Summary: summary, Support: support}
}

// Answer implements Claimant.
func (RecordedClaimant) Answer(claim *Claim, objections []Objection) Rebuttal {
	r := Rebuttal{Refuted: map[ObjectionCode]string{}}
	if claim == nil {
		return r
	}
	evidence := strings.TrimSpace(claim.Evidence)
	repro := strings.TrimSpace(claim.Reproduction)
	for _, o := range objections {
		switch o.Code {
		case ObjectionThinEvidence:
			if hasRawArtifact(evidence) {
				r.Refuted[o.Code] = "the recorded evidence includes a raw artifact"
			}
		case ObjectionUnverified:
			if claim.OracleVerdict == OracleVerified {
				r.Refuted[o.Code] = "a positive oracle signal is recorded"
			}
		case ObjectionUnratedSeverity:
			if validSeverity(strings.ToLower(strings.TrimSpace(claim.Severity))) {
				r.Refuted[o.Code] = "the severity is within the rated vocabulary"
			}
		case ObjectionOverstatedConfidence:
			if evidence != "" || repro != "" {
				r.Refuted[o.Code] = "evidence or a reproduction is recorded"
			}
		}
		if _, ok := r.Refuted[o.Code]; !ok {
			r.Conceded = append(r.Conceded, o.Code)
		}
	}
	r.Summary = "refuted " + itoa(len(r.Refuted)) + ", conceded " + itoa(len(r.Conceded)) + " objection(s)"
	return r
}

// thinEvidenceRunes is the length below which prose-only evidence is thin.
const thinEvidenceRunes = 80

// rawArtifactMarkers are the shapes that make evidence a raw observation rather
// than a restated conclusion.
var rawArtifactMarkers = []string{
	"http://", "https://", "get /", "post /", "put /", "delete /", "curl ", "wget ",
	"```", "\n$ ", "http/1.", "http/2", "<html", "<?xml", "{\"", "select ", "union select",
}

// hasRawArtifact reports whether s carries a raw observation marker.
func hasRawArtifact(s string) bool {
	low := strings.ToLower(s)
	for _, m := range rawArtifactMarkers {
		if strings.Contains(low, m) {
			return true
		}
	}
	return false
}

// validSeverity reports whether sev is in the closed severity vocabulary.
func validSeverity(sev string) bool {
	switch sev {
	case "critical", "high", "medium", "low", "info":
		return true
	default:
		return false
	}
}

// objectTurn builds a challenger turn from a set of objections.
func objectTurn(round int, party, kind string, objections []Objection) Turn {
	return Turn{Round: round, Party: party, Kind: kind, Summary: summarizeObjections(objections), Codes: objectionCodes(objections)}
}

// summarizeObjections renders an ordered, compact objection summary.
func summarizeObjections(objections []Objection) string {
	parts := make([]string, 0, len(objections))
	for _, o := range objections {
		parts = append(parts, string(o.Code))
	}
	return itoa(len(objections)) + " objection(s): " + strings.Join(parts, ", ")
}

// objectionCodes returns the objection codes in order.
func objectionCodes(objections []Objection) []ObjectionCode {
	if len(objections) == 0 {
		return nil
	}
	out := make([]ObjectionCode, 0, len(objections))
	for _, o := range objections {
		out = append(out, o.Code)
	}
	return out
}

// sortedCodes returns a map's keys in stable order.
func sortedCodes(m map[ObjectionCode]string) []ObjectionCode {
	if len(m) == 0 {
		return nil
	}
	out := make([]ObjectionCode, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// appendUniqueCode appends a code if it is not already present.
func appendUniqueCode(codes []ObjectionCode, code ObjectionCode) []ObjectionCode {
	for _, c := range codes {
		if c == code {
			return codes
		}
	}
	return append(codes, code)
}

// joinCodes renders objection codes in order.
func joinCodes(objections []Objection) string {
	parts := make([]string, 0, len(objections))
	for _, o := range objections {
		parts = append(parts, string(o.Code))
	}
	return strings.Join(parts, ", ")
}

// joinCodeValues renders a code slice in order.
func joinCodeValues(codes []ObjectionCode) string {
	parts := make([]string, 0, len(codes))
	for _, c := range codes {
		parts = append(parts, string(c))
	}
	return strings.Join(parts, ", ")
}

// itoa is a tiny non-negative int formatter that avoids pulling fmt into hot
// string building.
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
