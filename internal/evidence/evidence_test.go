package evidence

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"kestrel/internal/database"
	"kestrel/internal/findings"
	"kestrel/internal/testcoverage"
)

func TestLatestTimestampNewestAcrossRecords(t *testing.T) {
	base := time.Date(2026, 12, 24, 1, 2, 3, 0, time.UTC)
	cleaned := base.Add(5 * time.Minute)
	s := Set{
		Findings: findings.Set{Items: []*database.Vulnerability{
			{CreatedAt: base, UpdatedAt: base.Add(time.Minute)},
		}},
		Decisions: []*database.DecisionLogEntry{
			{CreatedAt: base.Add(2 * time.Minute)},
		},
		TestObjects: []*database.TestObject{
			{CreatedAt: base, CleanedAt: &cleaned},
		},
		Artifacts: map[string][]*database.FindingEvidence{
			"f1": {{CreatedAt: base.Add(3 * time.Minute)}},
		},
		TestCoverage: []*testcoverage.Entry{
			{CreatedAt: base.Add(4 * time.Minute)},
		},
	}
	if got := s.LatestTimestamp(); !got.Equal(cleaned) {
		t.Fatalf("LatestTimestamp() = %s, want %s", got, cleaned)
	}
	if got := (Set{}).LatestTimestamp(); !got.IsZero() {
		t.Fatalf("empty set LatestTimestamp() = %s, want zero", got)
	}
}

func newTestDB(t *testing.T) *database.DB {
	t.Helper()
	db, err := database.NewDB(filepath.Join(t.TempDir(), "evidence.db"), zap.NewNop())
	if err != nil {
		t.Fatalf("NewDB: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func seedProject(t *testing.T, db *database.DB) *database.Project {
	t.Helper()
	proj, err := db.CreateProject(&database.Project{Name: "Evidence"})
	if err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	return proj
}

// TestLoadFailsClosedOnUnreadableFinding pins the core rule: a finding the
// reader cannot decode is an error, not a row silently dropped, so a corrupt
// committed store can never be assembled into a smaller (possibly clean) set.
func TestLoadFailsClosedOnUnreadableFinding(t *testing.T) {
	db := newTestDB(t)
	proj := seedProject(t, db)

	if _, err := db.CreateVulnerability(&database.Vulnerability{
		ProjectID: proj.ID, Title: "Readable", Severity: "high", Status: "confirmed",
	}); err != nil {
		t.Fatalf("CreateVulnerability: %v", err)
	}
	// A row whose cvss_score is not a number cannot be scanned into the model.
	if _, err := db.Exec(`INSERT INTO vulnerabilities (id, project_id, title, severity, status, cvss_score, created_at, updated_at)
		VALUES ('corrupt-1', ?, 'Corrupt', 'critical', 'confirmed', 'not-a-number', datetime('now'), datetime('now'))`, proj.ID); err != nil {
		t.Fatalf("seed corrupt row: %v", err)
	}

	if _, err := Load(db, proj.ID); err == nil {
		t.Fatal("Load must fail closed on an unreadable finding, not return a partial set")
	} else if !strings.Contains(err.Error(), "findings") {
		t.Fatalf("error should name the failing component, got: %v", err)
	}
}

// TestLoadReturnsEveryComponent pins that a fully readable store yields every
// component the deliverable is assembled from.
func TestLoadReturnsEveryComponent(t *testing.T) {
	db := newTestDB(t)
	proj := seedProject(t, db)

	vuln, err := db.CreateVulnerability(&database.Vulnerability{
		ProjectID: proj.ID, Title: "Readable", Severity: "high", Status: "confirmed",
	})
	if err != nil {
		t.Fatalf("CreateVulnerability: %v", err)
	}
	if _, err := db.RecordDecision(&database.DecisionLogEntry{ProjectID: proj.ID, Action: "scan", Rationale: "cover the surface"}); err != nil {
		t.Fatalf("RecordDecision: %v", err)
	}
	if _, err := db.SaveVerification(&database.FindingVerification{VulnerabilityID: vuln.ID, ProjectID: proj.ID, Verdict: "verified"}); err != nil {
		t.Fatalf("SaveVerification: %v", err)
	}
	if _, err := db.RecordTestObject(&database.TestObject{ProjectID: proj.ID, Kind: "account", Identifier: "acct-1"}); err != nil {
		t.Fatalf("RecordTestObject: %v", err)
	}

	set, err := Load(db, proj.ID)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(set.Findings.Items) != 1 {
		t.Fatalf("findings = %d, want 1", len(set.Findings.Items))
	}
	if len(set.Decisions) != 1 {
		t.Fatalf("decisions = %d, want 1", len(set.Decisions))
	}
	if len(set.TestObjects) != 1 {
		t.Fatalf("test objects = %d, want 1", len(set.TestObjects))
	}
	if set.Verdicts[vuln.ID] != "verified" {
		t.Fatalf("verdict = %q, want verified", set.Verdicts[vuln.ID])
	}
	if set.Suppressions == nil {
		t.Fatal("suppressions map should never be nil")
	}

	sum := set.Summary(proj.Name)
	if sum.Project != proj.Name {
		t.Fatalf("summary project = %q, want %q", sum.Project, proj.Name)
	}
	if sum.Findings != 1 || sum.Decisions != 1 || sum.TestObjects != 1 {
		t.Fatalf("summary counts wrong: %+v", sum)
	}
	if sum.Verdicts["verified"] != 1 {
		t.Fatalf("summary verdicts = %+v, want verified:1", sum.Verdicts)
	}
	if !strings.HasPrefix(sum.Digest, "sha256:") {
		t.Fatalf("digest = %q, want a sha256 content address", sum.Digest)
	}
}

// TestDigestIsContentAddressed pins that the digest is a function of committed
// content: identical evidence digests the same, and a change to a finding's
// identity, severity or verdict changes it.
func TestDigestIsContentAddressed(t *testing.T) {
	db := newTestDB(t)
	proj := seedProject(t, db)

	mk := func(title, severity string) *database.Vulnerability {
		v, err := db.CreateVulnerability(&database.Vulnerability{
			ProjectID: proj.ID, Title: title, Severity: severity, Status: "confirmed",
		})
		if err != nil {
			t.Fatalf("CreateVulnerability: %v", err)
		}
		return v
	}
	a := mk("Open redirect", "medium")
	b := mk("Reflected XSS", "high")

	first, err := Load(db, proj.ID)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	// Re-assembling the same committed state yields the same digest.
	again, err := Load(db, proj.ID)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if first.Digest() != again.Digest() {
		t.Fatalf("digest is not stable for the same committed state: %s vs %s", first.Digest(), again.Digest())
	}

	// A new verdict is part of the evidence and must change the digest.
	if _, err := db.SaveVerification(&database.FindingVerification{VulnerabilityID: a.ID, ProjectID: proj.ID, Verdict: "refuted"}); err != nil {
		t.Fatalf("SaveVerification: %v", err)
	}
	withVerdict, err := Load(db, proj.ID)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if withVerdict.Digest() == first.Digest() {
		t.Fatal("a changed verdict must change the evidence digest")
	}

	// A re-rated severity is a different committed set.
	if _, err := db.Exec(`UPDATE vulnerabilities SET severity='critical' WHERE id=?`, b.ID); err != nil {
		t.Fatalf("re-rate severity: %v", err)
	}
	rerated, err := Load(db, proj.ID)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if rerated.Digest() == withVerdict.Digest() {
		t.Fatal("a re-rated severity must change the evidence digest")
	}
}

// TestSummaryCountsUnrated: an unknown severity is surfaced in the evidence
// summary rather than folded into a known bucket.
func TestSummaryCountsUnrated(t *testing.T) {
	db := newTestDB(t)
	proj := seedProject(t, db)

	if _, err := db.Exec(`INSERT INTO vulnerabilities (id, project_id, title, severity, status, created_at, updated_at)
		VALUES ('unrated-1', ?, 'Unrated', 'sev:critical', 'confirmed', datetime('now'), datetime('now'))`, proj.ID); err != nil {
		t.Fatalf("seed unrated row: %v", err)
	}
	set, err := Load(db, proj.ID)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	sum := set.Summary("")
	if sum.Findings != 1 || sum.FindingsUnrated != 1 {
		t.Fatalf("summary = %+v, want 1 finding with 1 unrated", sum)
	}
}
