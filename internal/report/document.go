package report

import (
	"encoding/json"
	"math"
	"strings"
	"time"

	"kestrel/internal/artifact"
	"kestrel/internal/database"
	"kestrel/internal/decay"
	"kestrel/internal/mcp"
	"kestrel/internal/modeltier"
	"kestrel/internal/runstate"
	"kestrel/internal/testcoverage"
	"kestrel/internal/triage"
)

// ReportSchemaVersion names the canonical report document's schema. It is a
// stable identifier a consumer can branch on; a breaking change to the JSON
// shape bumps the version.
const ReportSchemaVersion = "kestrel.report/v1"

// Document is the canonical report: the one projection of a project's findings
// and evidence that every report renderer reads.
//
// It exists so a fact cannot differ between formats. Before it, Markdown, SARIF
// and the printable PDF each re-derived the severity buckets, the verification
// verdict, the reliability cap, the age-based freshness and the cheap-triage
// label from the raw store — the same arithmetic in several places, free to
// drift apart silently. BuildDocument computes each derived fact exactly once,
// and RenderMarkdownDocument, GenerateSARIFDocument, RenderHTMLDocument and the
// PDF adapter are pure functions of one Document.
type Document struct {
	SchemaVersion string
	// GeneratedAt is the instant the report speaks for; age-based annotations
	// are measured against Now (which defaults to GeneratedAt).
	GeneratedAt time.Time
	// Now is the reference instant age-based annotations were computed against.
	Now     time.Time
	Project ReportProject
	Tool    ReportTool
	Summary ReportSummary
	// Findings is in the order the store supplied; every renderer preserves it.
	Findings []Finding
	// Assessment and Coverage are the completeness contract and the coverage
	// ledger. They are held as their typed values (the renderers read Reasons,
	// Entries and Summary) and serialized through their Map view.
	Assessment *runstate.Assessment
	Coverage   *runstate.Coverage
	// Surface is the host-level coverage ledger derived from the declared scope,
	// recorded executions, assets and findings.
	Surface *SurfaceCoverage
	// TestCoverage is the opt-in agent-reported endpoint/component x risk-area
	// coverage ledger, reconciled against machine-observed state. It is separate
	// from the machine-derived Surface ledger and carries agent_reported
	// provenance.
	TestCoverage   *testcoverage.Ledger
	Decisions      []*database.DecisionLogEntry
	TestObjects    []*database.TestObject
	ToolExecutions []*mcp.ToolExecution
	Authorization  *AuthorizationEvidence
}

// ReportProject identifies what the report is about.
type ReportProject struct {
	ID   string `json:"id,omitempty"`
	Name string `json:"name,omitempty"`
}

// ReportTool records the producer and the invocation the report describes, so a
// consumer can see which command produced it and when the run started and ended.
type ReportTool struct {
	Name        string    `json:"name"`
	Version     string    `json:"version"`
	CommandLine string    `json:"command_line,omitempty"`
	StartTime   time.Time `json:"start_time,omitzero"`
	EndTime     time.Time `json:"end_time,omitzero"`
}

// ReportSummary is the one set of counts every format renders. It is computed
// once, from the same finding set the document carries, so a header, a SARIF
// invocation and a PDF cover page cannot disagree.
type ReportSummary struct {
	Total    int `json:"total"`
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Info     int `json:"info"`
	// Unrated counts findings whose severity is outside the closed vocabulary.
	// They are included in Total and never folded into Info.
	Unrated int `json:"unrated"`
	// Stale counts findings whose evidence is older than the staleness
	// threshold, when relevance decay annotates them.
	Stale int `json:"stale,omitempty"`
	// StaleAfterDays is the threshold the Stale count was computed against, so a
	// renderer can describe it without re-reading a policy.
	StaleAfterDays int `json:"stale_after_days,omitempty"`
	// Verified counts findings the non-LLM oracle proved.
	Verified int `json:"verified,omitempty"`
	// TriageLikelyFalsePositive and TriageSupported count the cheap, non-LLM
	// triage labels. A label is a hint, never a suppression.
	TriageLikelyFalsePositive int `json:"triage_likely_false_positive,omitempty"`
	TriageSupported           int `json:"triage_supported,omitempty"`
	// DuplicateFindings counts findings that share a stable fingerprint with
	// another finding in the same set.
	DuplicateFindings int `json:"duplicate_findings,omitempty"`
}

// Finding is one finding in the canonical report: the findings-store row plus
// every derived annotation a renderer needs, computed once here.
type Finding struct {
	Vuln *database.Vulnerability `json:"vuln"`
	// SeverityLabel is the display label: an uppercased known severity, or
	// "UNRATED" for a severity outside the closed vocabulary.
	SeverityLabel    string     `json:"severity_label"`
	Unrated          bool       `json:"unrated,omitempty"`
	RuleID           string     `json:"rule_id"`
	Level            string     `json:"level"`
	SecuritySeverity string     `json:"security_severity,omitempty"`
	CVSS             CVSSResult `json:"cvss"`
	// Fingerprint is the stable cross-scan identity (see FindingFingerprint);
	// suppressions key off it.
	Fingerprint string `json:"fingerprint"`
	// DuplicateCount is the number of *other* findings in this set that share
	// the finding's stable fingerprint, when cheap triage is enabled.
	DuplicateCount int    `json:"duplicate_count,omitempty"`
	Verdict        string `json:"verdict,omitempty"`
	// Reliability is the machine-derived confidence cap, when enabled.
	Reliability *ReliabilityAnnotation `json:"reliability,omitempty"`
	// Relevance is the age-based freshness, when enabled.
	Relevance *RelevanceAnnotation `json:"relevance,omitempty"`
	// Triage is the cheap, non-LLM label, when it annotates the finding.
	Triage *TriageAnnotation `json:"triage,omitempty"`
	// Suppressed reports whether the finding's fingerprint is on the suppression
	// list, and Suppression is the accepted-false-positive justification.
	Suppressed  bool   `json:"suppressed,omitempty"`
	Suppression string `json:"suppression,omitempty"`
	// PoC redaction, set only when the document was built with RedactPoC.
	PoCRedacted bool   `json:"poc_redacted,omitempty"`
	PoCDigest   string `json:"poc_digest,omitempty"`
	PoCBytes    int    `json:"poc_bytes,omitempty"`
	// Evidence is the finding's bound, content-addressed artifacts, each with
	// its verification recomputed from the stored bytes.
	Evidence []EvidenceArtifact `json:"evidence,omitempty"`
	// Proof is the one-word strength of what backs the finding, derived from the
	// verdict and the artifacts above so a reader can tell a capture from a
	// claim without reading the whole section.
	Proof *ProofStrength `json:"proof,omitempty"`
}

// EvidenceArtifact is one content-addressed capture bound to a finding. Its
// Verified flag is the recorded SHA-256 re-checked against the stored bytes, so
// a renderer can show a verified artifact and flag one that no longer matches
// what was recorded rather than trusting it silently.
type EvidenceArtifact struct {
	ID       string `json:"id,omitempty"`
	Kind     string `json:"kind"`
	Role     string `json:"role"`
	Origin   string `json:"origin"`
	Note     string `json:"note,omitempty"`
	Content  string `json:"content,omitempty"`
	SHA256   string `json:"sha256"`
	Size     int64  `json:"size"`
	Verified bool   `json:"verified"`
	Redacted bool   `json:"redacted,omitempty"`
	// SourceExecution is the recorded tool execution the artifact was read
	// from, when Kestrel captured it itself. It makes the receipt traceable to
	// the exchange in the traffic log rather than only to a quote in the
	// finding.
	SourceExecution string `json:"source_execution_id,omitempty"`
}

// ReliabilityAnnotation is a machine-derived confidence cap bound to the model
// tier that produced a finding. It never changes the agent's own confidence.
type ReliabilityAnnotation struct {
	Label       string `json:"label"`
	Tier        string `json:"tier"`
	Discounted  bool   `json:"discounted,omitempty"`
	Reason      string `json:"reason,omitempty"`
	SourceModel string `json:"source_model,omitempty"`
}

// RelevanceAnnotation is an age-based freshness signal. It never changes a
// finding's severity and never removes it: a stale finding is flagged, not
// hidden.
type RelevanceAnnotation struct {
	Score      int       `json:"score"`
	ObservedAt time.Time `json:"observed_at,omitzero"`
	Stale      bool      `json:"stale,omitempty"`
}

// TriageAnnotation is the cheap, deterministic, non-LLM label: a false-positive
// likelihood and a relative priority under a closed label vocabulary.
type TriageAnnotation struct {
	Label        string `json:"label"`
	FPLikelihood int    `json:"fp_likelihood"`
	Priority     int    `json:"priority"`
}

// BuildInput is everything BuildDocument reads. It is the union of the inputs
// the individual renderers used to take directly, so one call produces the
// document every format then renders from.
type BuildInput struct {
	Project        *database.Project
	Vulns          []*database.Vulnerability
	ToolExecutions []*mcp.ToolExecution
	// Assets are the hosts recorded as assets for the project (optional). They
	// contribute discovered hosts to the surface coverage ledger.
	Assets      []*database.Asset
	Decisions   []*database.DecisionLogEntry
	TestObjects []*database.TestObject
	// TestCoverageEntries are the project's persisted agent-reported coverage
	// entries (optional). Only loaded when the ledger already has entries, so a
	// default build produces exactly the same document as before.
	TestCoverageEntries []*testcoverage.Entry
	Authorization       *AuthorizationEvidence

	Assessment *runstate.Assessment
	Coverage   *runstate.Coverage

	// Verdicts maps a vulnerability ID to its non-LLM verification verdict
	// ("verified", "refuted", "inconclusive").
	Verdicts map[string]string
	// Suppressions maps a finding fingerprint to a justification.
	Suppressions map[string]string
	// Evidence maps a vulnerability ID to its bound, content-addressed
	// artifacts, oldest first.
	Evidence map[string][]*database.FindingEvidence

	Reliability modeltier.Policy
	Relevance   decay.Policy
	Scoring     triage.Policy

	// RedactPoC applies "describe, don't embed" to the document's findings: the
	// literal PoC-bearing fields are replaced with a placeholder plus a content
	// digest. It is applied here, once, so every format is redacted identically.
	RedactPoC bool

	// GeneratedAt is the report's reference instant; Now, when set, overrides
	// the clock age-based annotations are measured against. StartTime/EndTime
	// and CommandLine describe the invocation.
	GeneratedAt time.Time
	Now         time.Time
	StartTime   time.Time
	EndTime     time.Time
	CommandLine string
	ToolVersion string
}

// BuildDocument computes the canonical report document: the single place the
// findings' derived facts are computed. It is deterministic given its input (the
// only clock it reads is the one it is handed), so the same store and the same
// instant always produce the same bytes.
func BuildDocument(in BuildInput) *Document {
	genTime := in.GeneratedAt
	if genTime.IsZero() {
		genTime = in.StartTime
	}
	if genTime.IsZero() {
		genTime = time.Now().UTC()
	}
	now := in.Now
	if now.IsZero() {
		now = genTime
	}
	// Second-granular clocks keep the document byte-stable for the same state,
	// so an idempotent re-publication of a report is byte-identical.
	genTime = genTime.Truncate(time.Second)
	now = now.Truncate(time.Second)

	// A coverage gap is an incompleteness reason, and the completeness contract
	// is the same for every format. The assessment is annotated on a copy, so
	// building a document neither mutates the caller's record nor accumulates a
	// duplicate reason when the same input is built twice.
	assessment := in.Assessment
	if in.Coverage != nil && assessment != nil {
		assessment = assessment.Clone()
		ObserveCoverage(assessment, in.Coverage)
	}

	toolVersion := in.ToolVersion
	if toolVersion == "" {
		toolVersion = DefaultToolVersion
	}

	doc := &Document{
		SchemaVersion: ReportSchemaVersion,
		GeneratedAt:   genTime,
		Now:           now,
		Tool: ReportTool{
			Name:        ToolName,
			Version:     toolVersion,
			CommandLine: in.CommandLine,
			StartTime:   in.StartTime.Truncate(time.Second),
			EndTime:     in.EndTime.Truncate(time.Second),
		},
		Assessment:     assessment,
		Coverage:       in.Coverage,
		Decisions:      in.Decisions,
		TestObjects:    in.TestObjects,
		ToolExecutions: in.ToolExecutions,
		Authorization:  in.Authorization,
	}
	if in.Project != nil {
		doc.Project = ReportProject{ID: in.Project.ID, Name: in.Project.Name}
	}

	if surface := BuildSurfaceCoverage(in.Project, in.Assets, in.ToolExecutions, in.Vulns); surface != nil && (surface.Declared > 0 || len(surface.Entries) > 0) {
		doc.Surface = surface
	}
	doc.TestCoverage = buildTestCoverageLedger(in.TestCoverageEntries, in.Vulns, in.ToolExecutions)

	scoring := in.Scoring.EnabledEffective()

	// A repeated finding raises the false-positive likelihood, counted from this
	// report's own finding set — never from hidden state.
	dupCounts := map[string]int{}
	if scoring {
		for _, v := range in.Vulns {
			if v == nil {
				continue
			}
			dupCounts[FindingFingerprint(v)]++
		}
	}

	for _, v := range in.Vulns {
		if v == nil {
			continue
		}
		// The document owns a normalized copy of each finding: timestamps are
		// second-granular (matching every rendered artifact) so the same recorded
		// state always serializes to the same bytes, and a renderer holding the
		// document can never mutate the caller's store row.
		vc := *v
		vc.CreatedAt = vc.CreatedAt.Truncate(time.Second)
		vc.UpdatedAt = vc.UpdatedAt.Truncate(time.Second)
		v = &vc

		level, securitySeverity := MapSeverityToLevel(v.Severity)
		f := Finding{
			Vuln:             v,
			SeverityLabel:    severityDisplayLabel(v.Severity),
			Unrated:          !database.IsKnownFindingSeverity(v.Severity),
			RuleID:           NormalizeRuleID(v.Type, v.Title),
			Level:            level,
			SecuritySeverity: securitySeverity,
			CVSS:             CVSSForVulnerability(v),
			Fingerprint:      FindingFingerprint(v),
			Verdict:          in.Verdicts[v.ID],
		}

		if scoring {
			f.DuplicateCount = dupCounts[f.Fingerprint] - 1
			if f.DuplicateCount > 0 {
				doc.Summary.DuplicateFindings++
			}
		}
		if ann, ok := in.Reliability.EffectiveConfidence(v.Confidence, f.Verdict == "verified", v.SourceModel); ok {
			f.Reliability = &ReliabilityAnnotation{
				Label:       ann.Label,
				Tier:        string(ann.Tier),
				Discounted:  ann.Discounted,
				Reason:      ann.Reason,
				SourceModel: v.SourceModel,
			}
		}
		stale := false
		if in.Relevance.Annotates() {
			observedAt := decay.Since(v.UpdatedAt, v.CreatedAt)
			stale = in.Relevance.IsStale(observedAt, now)
			f.Relevance = &RelevanceAnnotation{
				Score:      in.Relevance.Percent(observedAt, now),
				ObservedAt: observedAt,
				Stale:      stale,
			}
			if stale {
				doc.Summary.Stale++
			}
		}
		if scoring {
			a := in.Scoring.Assess(triageSignals(v, f.Verdict, f.DuplicateCount, stale))
			if a.Annotates() {
				f.Triage = &TriageAnnotation{Label: a.Label, FPLikelihood: a.FPLikelihood, Priority: a.Priority}
				switch a.Label {
				case triage.LabelLikelyFalsePositive:
					doc.Summary.TriageLikelyFalsePositive++
				case triage.LabelSupported:
					doc.Summary.TriageSupported++
				}
			}
		}
		if len(in.Suppressions) > 0 {
			if just, ok := in.Suppressions[f.Fingerprint]; ok {
				f.Suppressed = true
				f.Suppression = just
			}
		}
		if f.Verdict == "verified" {
			doc.Summary.Verified++
		}

		if refs := in.Evidence[v.ID]; len(refs) > 0 {
			f.Evidence = buildEvidence(refs)
			if in.RedactPoC {
				f.Evidence = redactEvidence(f.Evidence)
			}
		}
		f.Proof = ProofStrengthOf(f.Verdict, f.Evidence)

		switch strings.ToLower(strings.TrimSpace(v.Severity)) {
		case "critical":
			doc.Summary.Critical++
		case "high":
			doc.Summary.High++
		case "medium":
			doc.Summary.Medium++
		case "low":
			doc.Summary.Low++
		case "info":
			doc.Summary.Info++
		default:
			doc.Summary.Unrated++
		}

		if in.RedactPoC {
			f = redactFinding(f)
		}
		doc.Findings = append(doc.Findings, f)
	}
	doc.Summary.Total = len(doc.Findings)
	if in.Relevance.Annotates() {
		doc.Summary.StaleAfterDays = staleAfterDays(in.Relevance)
	}
	return doc
}

// redactFinding returns a copy of f whose PoC-bearing fields are withheld, with
// the withheld digest and size recorded so the redaction is auditable. The
// original vulnerability is not mutated: the document holds the redacted copy.
func redactFinding(f Finding) Finding {
	if f.Vuln == nil {
		return f
	}
	evidence, repro, digest, omitted := RedactPoC(f.Vuln)
	if omitted == 0 {
		return f
	}
	cp := *f.Vuln
	cp.Evidence = evidence
	cp.ReproSteps = repro
	f.Vuln = &cp
	f.PoCRedacted = true
	f.PoCDigest = digest
	f.PoCBytes = omitted
	return f
}

// buildEvidence projects a finding's stored artifacts into the canonical
// document, re-verifying each recorded SHA-256 against the stored bytes so the
// document carries the verification result rather than a claim of one.
func buildEvidence(refs []*database.FindingEvidence) []EvidenceArtifact {
	out := make([]EvidenceArtifact, 0, len(refs))
	for _, e := range refs {
		if e == nil {
			continue
		}
		out = append(out, EvidenceArtifact{
			ID:              e.ID,
			Kind:            e.Kind,
			Role:            e.Role,
			Origin:          e.Origin,
			Note:            e.Note,
			Content:         e.Content,
			SHA256:          e.SHA256,
			Size:            e.Size,
			Verified:        artifact.Verify(e.Content, e.SHA256),
			SourceExecution: e.SourceExecution,
		})
	}
	return out
}

// redactEvidence withholds each artifact's bytes under "describe, don't embed",
// keeping the manifest (id, kind, role, origin, sha256, size) so an artifact is
// still identifiable and correlatable with the copy held in Kestrel. The content
// address is unchanged, so a reader can re-hash the withheld artifact elsewhere.
func redactEvidence(in []EvidenceArtifact) []EvidenceArtifact {
	out := make([]EvidenceArtifact, 0, len(in))
	for _, a := range in {
		if a.Content != "" {
			a.Content = poCOmittedPlaceholder
			a.Redacted = true
		}
		out = append(out, a)
	}
	return out
}

// FindFinding returns the canonical finding for a vulnerability id and whether
// it was found, so a caller can look one up without re-deriving anything.
func (d *Document) FindFinding(id string) (Finding, bool) {
	if d == nil {
		return Finding{}, false
	}
	for _, f := range d.Findings {
		if f.Vuln != nil && f.Vuln.ID == id {
			return f, true
		}
	}
	return Finding{}, false
}

// MarshalOptions controls the canonical JSON serialization.
type MarshalOptions struct {
	// Pretty indents the document.
	Pretty bool
}

// documentJSON is the serializable view of a Document. It exists because the
// completeness contract and the coverage ledger are opaque types with no JSON
// shape of their own; their Map view is what a consumer reads.
type documentJSON struct {
	SchemaVersion  string                       `json:"schema_version"`
	GeneratedAt    time.Time                    `json:"generated_at"`
	Project        ReportProject                `json:"project"`
	Tool           ReportTool                   `json:"tool"`
	Summary        ReportSummary                `json:"summary"`
	Findings       []Finding                    `json:"findings"`
	Assessment     map[string]interface{}       `json:"assessment,omitempty"`
	Coverage       map[string]interface{}       `json:"coverage,omitempty"`
	Surface        *SurfaceCoverage             `json:"surface_coverage,omitempty"`
	TestCoverage   *testcoverage.Ledger         `json:"test_coverage,omitempty"`
	Decisions      []*database.DecisionLogEntry `json:"decisions,omitempty"`
	TestObjects    []*database.TestObject       `json:"test_objects,omitempty"`
	ToolExecutions []*mcp.ToolExecution         `json:"tool_executions,omitempty"`
	Authorization  *AuthorizationEvidence       `json:"authorization,omitempty"`
}

// view projects the document into its serializable shape.
func (d *Document) view() documentJSON {
	v := documentJSON{
		SchemaVersion:  d.SchemaVersion,
		GeneratedAt:    d.GeneratedAt,
		Project:        d.Project,
		Tool:           d.Tool,
		Summary:        d.Summary,
		Findings:       d.Findings,
		Surface:        d.Surface,
		TestCoverage:   d.TestCoverage,
		Decisions:      d.Decisions,
		TestObjects:    d.TestObjects,
		ToolExecutions: d.ToolExecutions,
		Authorization:  d.Authorization,
	}
	if d.Assessment != nil {
		v.Assessment = d.Assessment.Map()
	}
	if d.Coverage != nil {
		v.Coverage = d.Coverage.Map()
	}
	return v
}

// MarshalDocument serializes the canonical document. The output is a
// deterministic function of the document, so the same document always produces
// the same bytes.
func MarshalDocument(doc *Document, opts MarshalOptions) ([]byte, error) {
	if doc == nil {
		return nil, nil
	}
	view := doc.view()
	if opts.Pretty {
		return json.MarshalIndent(view, "", "  ")
	}
	return json.Marshal(view)
}

// ParseDocument reads a canonical report document back from JSON. The
// completeness contract and the coverage ledger are read back through their
// typed constructors, so a renderer can re-render a stored report without the
// datastore.
func ParseDocument(data []byte) (*Document, error) {
	var view documentJSON
	if err := json.Unmarshal(data, &view); err != nil {
		return nil, err
	}
	doc := &Document{
		SchemaVersion:  view.SchemaVersion,
		GeneratedAt:    view.GeneratedAt,
		Project:        view.Project,
		Tool:           view.Tool,
		Summary:        view.Summary,
		Findings:       view.Findings,
		Decisions:      view.Decisions,
		TestObjects:    view.TestObjects,
		ToolExecutions: view.ToolExecutions,
		Surface:        view.Surface,
		TestCoverage:   view.TestCoverage,
		Authorization:  view.Authorization,
	}
	if view.Assessment != nil {
		a, err := runstate.AssessmentFromMap(view.Assessment)
		if err != nil {
			return nil, err
		}
		doc.Assessment = a
	}
	if view.Coverage != nil {
		c, err := runstate.CoverageFromMap(view.Coverage)
		if err != nil {
			return nil, err
		}
		doc.Coverage = c
	}
	return doc, nil
}

// staleAfterDays returns the staleness threshold in whole days, rounded the same
// way the human-facing rendering rounds it, so a JSON consumer and a rendered
// report describe the same threshold.
func staleAfterDays(p decay.Policy) int {
	if p.StaleAfter <= 0 {
		return 0
	}
	return int(math.Round(p.StaleAfter.Hours() / 24))
}

// staleThreshold renders the document's staleness threshold as a whole-day
// count (for example "180d"), matching decay.HumanizeDays.
func (d *Document) staleThreshold() string {
	return decay.HumanizeDays(time.Duration(d.Summary.StaleAfterDays) * 24 * time.Hour)
}
