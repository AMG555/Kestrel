package report

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"kestrel/internal/database"
	"kestrel/internal/runstate"
	"kestrel/internal/triage"
)

// documentVulns is a finding set that exercises every derived fact the document
// computes: a verified critical, a duplicate of it (same fingerprint), a stale
// one, and a severity outside the closed vocabulary.
func documentVulns(now time.Time) []*database.Vulnerability {
	return []*database.Vulnerability{
		{
			ID: "crit-1", Title: "Critical SQL injection", Severity: "critical",
			Status: "confirmed", Type: "CWE-89", Target: "https://api.test/item",
			Evidence: pocPayload, ReproSteps: "1. send the request",
			Confidence: "high", SourceModel: "gpt-4o-mini",
			CreatedAt: now.Add(-400 * 24 * time.Hour), UpdatedAt: now.Add(-400 * 24 * time.Hour),
		},
		{
			ID: "dup-1", Title: "Critical SQL injection", Severity: "critical",
			Status: "confirmed", Type: "CWE-89", Target: "https://api.test/item",
			CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "weird-1", Title: "Severity Kestrel cannot rate", Severity: "informational",
			Status: "open", CreatedAt: now, UpdatedAt: now,
		},
	}
}

// TestBuildDocumentComputesDerivedFactsOnce pins the document as the single
// place a finding's derived facts are computed: the buckets, the unrated
// separation, the verified count, the duplicate count and the age-based stale
// flag all come out of one call.
func TestBuildDocumentComputesDerivedFactsOnce(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	vulns := documentVulns(now)

	doc := BuildDocument(BuildInput{
		Project:      &database.Project{ID: "p1", Name: "Acme"},
		Vulns:        vulns,
		Verdicts:     map[string]string{"crit-1": "verified"},
		Suppressions: map[string]string{FindingFingerprint(vulns[2]): "accepted noise"},
		Reliability:  reliabilityPolicy(),
		Relevance:    relevancePolicy(),
		Scoring:      triage.Policy{Enabled: true},
		GeneratedAt:  now,
	})

	if doc.SchemaVersion != ReportSchemaVersion {
		t.Fatalf("schema version = %q", doc.SchemaVersion)
	}
	if doc.Project.ID != "p1" || doc.Project.Name != "Acme" {
		t.Fatalf("project = %+v", doc.Project)
	}
	if doc.Tool.Version != DefaultToolVersion {
		t.Fatalf("tool version = %q", doc.Tool.Version)
	}
	if doc.Summary.Total != 3 || doc.Summary.Critical != 2 {
		t.Fatalf("summary = %+v", doc.Summary)
	}
	// An unrecognized severity is named, never folded into Informational.
	if doc.Summary.Unrated != 1 || doc.Summary.Info != 0 {
		t.Fatalf("unrated must be separate from informational: %+v", doc.Summary)
	}
	if doc.Summary.Verified != 1 {
		t.Fatalf("verified = %d", doc.Summary.Verified)
	}
	if doc.Summary.Stale != 1 {
		t.Fatalf("stale = %d (only the 400-day-old finding)", doc.Summary.Stale)
	}
	if doc.Summary.DuplicateFindings != 2 {
		t.Fatalf("duplicate findings = %d", doc.Summary.DuplicateFindings)
	}
	if doc.Summary.StaleAfterDays != 180 {
		t.Fatalf("stale threshold days = %d", doc.Summary.StaleAfterDays)
	}

	// The unrated finding is suppressed by fingerprint, not laundered away.
	unrated, ok := doc.FindFinding("weird-1")
	if !ok {
		t.Fatal("weird-1 missing")
	}
	if !unrated.Unrated || unrated.SeverityLabel != "UNRATED" {
		t.Fatalf("unrated finding = %+v", unrated)
	}
	if !unrated.Suppressed || unrated.Suppression == "" {
		t.Fatalf("a suppressed finding must be marked, not dropped: %+v", unrated)
	}

	// The critical carries the machine-derived reliability cap and the verdict.
	crit, _ := doc.FindFinding("crit-1")
	if crit.Verdict != "verified" {
		t.Fatalf("verdict = %q", crit.Verdict)
	}
	if crit.Reliability == nil || crit.Reliability.Label == "" {
		t.Fatalf("reliability cap missing: %+v", crit.Reliability)
	}
	if crit.RuleID != "CWE-89" {
		t.Fatalf("rule id = %q", crit.RuleID)
	}
	if crit.Level != "error" || crit.SecuritySeverity != "9.0" {
		t.Fatalf("level/security-severity = %q/%q", crit.Level, crit.SecuritySeverity)
	}

	// The document owns a copy: trimming its timestamps must not touch the store.
	if !doc.Findings[0].Vuln.UpdatedAt.Equal(vulns[0].UpdatedAt) {
		t.Fatal("document mutated the caller's finding")
	}
}

// TestMarshalDocumentIsDeterministic pins the property the whole feature exists
// for: the same input and the same instant produce the same bytes, even when the
// input carries sub-second timestamps.
func TestMarshalDocumentIsDeterministic(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 6, 1, 12, 0, 0, 123456789, time.UTC)
	in := BuildInput{
		Project:     &database.Project{ID: "p1", Name: "Acme"},
		Vulns:       documentVulns(now),
		Verdicts:    map[string]string{"crit-1": "verified"},
		Relevance:   relevancePolicy(),
		Scoring:     triage.Policy{Enabled: true},
		GeneratedAt: now,
		StartTime:   now,
		CommandLine: "kestrel export json",
	}

	first, err := MarshalDocument(BuildDocument(in), MarshalOptions{Pretty: true})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	second, err := MarshalDocument(BuildDocument(in), MarshalOptions{Pretty: true})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if string(first) != string(second) {
		t.Fatalf("the document is not deterministic:\n%s\n---\n%s", first, second)
	}
	if bytes := []byte("2026-06-01T12:00:00.123456789Z"); strings.Contains(string(first), string(bytes)) {
		t.Fatal("sub-second timestamps must be normalized out of the document")
	}
}

// TestParseDocumentRoundTrips pins that a stored document can be re-rendered
// without the datastore: the summary, findings, completeness contract and
// coverage ledger all survive a JSON round trip.
func TestParseDocumentRoundTrips(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	assessment := runstate.NewAssessment()
	assessment.Observe(runstate.CodeOperationBlocked, 1, "exploit-runner")
	coverage := runstate.NewCoverage()
	coverage.Record("nuclei", false, runstate.MachineObserved, "blocked by policy")
	coverage.Record("nmap", true, runstate.MachineObserved, "")

	doc := BuildDocument(BuildInput{
		Vulns:       documentVulns(now),
		Assessment:  assessment,
		Coverage:    coverage,
		GeneratedAt: now,
	})
	data, err := MarshalDocument(doc, MarshalOptions{Pretty: true})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	back, err := ParseDocument(data)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if back.SchemaVersion != doc.SchemaVersion {
		t.Fatalf("schema version = %q", back.SchemaVersion)
	}
	if back.Summary != doc.Summary {
		t.Fatalf("summary drifted: %+v -> %+v", doc.Summary, back.Summary)
	}
	if len(back.Findings) != len(doc.Findings) {
		t.Fatalf("findings = %d, want %d", len(back.Findings), len(doc.Findings))
	}
	if back.Assessment == nil || back.Assessment.Incomplete() != doc.Assessment.Incomplete() {
		t.Fatalf("assessment did not round-trip: %+v -> %+v", doc.Assessment, back.Assessment)
	}
	if len(back.Assessment.Reasons()) != len(doc.Assessment.Reasons()) {
		t.Fatalf("assessment reasons did not round-trip")
	}
	if back.Coverage == nil || back.Coverage.TestedCount() != coverage.TestedCount() || back.Coverage.UntestedCount() != coverage.UntestedCount() {
		t.Fatalf("coverage did not round-trip: %+v -> %+v", coverage.Map(), back.Coverage.Map())
	}

	// The re-parsed document renders identical Markdown, so a stored report can
	// be re-rendered after the datastore is gone.
	if RenderMarkdownDocument(back) != RenderMarkdownDocument(doc) {
		t.Fatal("a round-tripped document must render identically")
	}
}

// TestParseDocumentRejectsUnknownAssessmentCode pins that the closed vocabulary
// is enforced on the read path too: a tampered document cannot smuggle in an
// unrecognized incompleteness reason.
func TestParseDocumentRejectsUnknownAssessmentCode(t *testing.T) {
	t.Parallel()
	data := []byte(`{"schema_version":"kestrel.report/v1","assessment":{"complete":false,"reasons":[{"code":"made_up_reason"}]}}`)
	if _, err := ParseDocument(data); err == nil {
		t.Fatal("an unknown assessment code must be rejected")
	}
}

// TestRenderersReadOneDocument pins the anti-drift property: the Markdown, SARIF
// and HTML renderers all report the same finding count from one document.
func TestRenderersReadOneDocument(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	doc := BuildDocument(BuildInput{
		Project:     &database.Project{ID: "p1", Name: "Acme"},
		Vulns:       documentVulns(now),
		GeneratedAt: now,
	})

	md := RenderMarkdownDocument(doc)
	if !strings.Contains(md, fmt.Sprintf("A total of **%d** vulnerabilities", doc.Summary.Total)) {
		t.Fatalf("markdown total disagrees with the document:\n%s", md)
	}

	sarif := GenerateSARIFDocument(doc, false)
	if got := len(sarif.Runs[0].Results); got != doc.Summary.Total {
		t.Fatalf("SARIF results = %d, document total = %d", got, doc.Summary.Total)
	}

	html := string(RenderHTMLDocument(doc, HTMLReportOptions{}))
	if !strings.Contains(html, fmt.Sprintf("%d total", doc.Summary.Total)) {
		t.Fatalf("html total disagrees with the document:\n%s", html)
	}
}

// TestDocumentRedactionAppliesToEveryFormat pins that redaction is decided once,
// in the document, so no renderer can leak the payload or omit the notice.
func TestDocumentRedactionAppliesToEveryFormat(t *testing.T) {
	t.Parallel()
	doc := BuildDocument(BuildInput{
		Vulns:     []*database.Vulnerability{redactFixture()},
		RedactPoC: true,
	})
	if len(doc.Findings) != 1 || !doc.Findings[0].PoCRedacted {
		t.Fatalf("finding was not redacted: %+v", doc.Findings)
	}
	if strings.Contains(doc.Findings[0].Vuln.Evidence, "UNION SELECT") {
		t.Fatal("the raw payload survived into the document")
	}

	if md := RenderMarkdownDocument(doc); strings.Contains(md, "UNION SELECT") || !strings.Contains(md, "PoC redacted by policy") {
		t.Fatalf("markdown redaction wrong:\n%s", md)
	}

	sarif := GenerateSARIFDocument(doc, false)
	raw, err := json.Marshal(sarif)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Contains(string(raw), "UNION SELECT") {
		t.Fatal("the raw payload survived into SARIF")
	}
	if sarif.Runs[0].Results[0].Properties["pocOmitted"] != true {
		t.Fatal("SARIF must record what was withheld")
	}

	if html := string(RenderHTMLDocument(doc, HTMLReportOptions{})); strings.Contains(html, "UNION SELECT") {
		t.Fatal("the raw payload survived into the HTML report")
	}
}

// TestBuildDocumentDoesNotMutateInputAssessment pins that annotating a document
// is side-effect free, so the same input can be built repeatedly.
func TestBuildDocumentDoesNotMutateInputAssessment(t *testing.T) {
	t.Parallel()
	assessment := runstate.NewAssessment()
	coverage := runstate.NewCoverage()
	coverage.Record("nuclei", false, runstate.MachineObserved, "blocked")

	in := BuildInput{Assessment: assessment, Coverage: coverage, GeneratedAt: time.Unix(0, 0).UTC()}
	BuildDocument(in)
	BuildDocument(in)

	if assessment.HasAny() {
		t.Fatalf("the caller's assessment must not be mutated: %+v", assessment.Reasons())
	}
	if assessment.Incomplete() {
		t.Fatal("the caller's assessment must stay complete")
	}
}
