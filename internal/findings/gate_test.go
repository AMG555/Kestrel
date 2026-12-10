package findings

import (
	"path/filepath"
	"strings"
	"testing"

	"go.uber.org/zap"

	"kestrel/internal/database"
)

func TestValidateClosedVocabulary(t *testing.T) {
	cases := []struct {
		name  string
		vuln  *database.Vulnerability
		codes []string
	}{
		{
			name: "valid",
			vuln: &database.Vulnerability{ID: "v1", Title: "SQLi", Severity: "High"},
		},
		{
			name:  "nil finding",
			vuln:  nil,
			codes: []string{IssueMissingID},
		},
		{
			name:  "missing id and title",
			vuln:  &database.Vulnerability{Severity: "low"},
			codes: []string{IssueMissingID, IssueMissingTitle},
		},
		{
			name:  "empty severity is unknown",
			vuln:  &database.Vulnerability{ID: "v1", Title: "t"},
			codes: []string{IssueUnknownSeverity},
		},
		{
			name:  "out-of-vocabulary severity",
			vuln:  &database.Vulnerability{ID: "v1", Title: "t", Severity: "none"},
			codes: []string{IssueUnknownSeverity},
		},
		{
			name: "case-insensitive vocabulary",
			vuln: &database.Vulnerability{ID: "v1", Title: "t", Severity: "CRITICAL"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			issues := Validate(tc.vuln)
			got := make([]string, 0, len(issues))
			for _, iss := range issues {
				got = append(got, iss.Code)
			}
			if strings.Join(got, ",") != strings.Join(tc.codes, ",") {
				t.Fatalf("codes = %v, want %v", got, tc.codes)
			}
		})
	}
}

func TestClassifyKeepsEveryFinding(t *testing.T) {
	items := []*database.Vulnerability{
		{ID: "v1", Title: "valid", Severity: "high"},
		{ID: "v2", Title: "bad severity", Severity: "sev:high"},
		{ID: "", Title: "no id", Severity: "low"},
	}
	set := Classify(items)
	if len(set.Items) != 3 {
		t.Fatalf("Items = %d, want 3 (nothing may be dropped)", len(set.Items))
	}
	if set.InvalidCount() != 2 {
		t.Fatalf("InvalidCount = %d, want 2", set.InvalidCount())
	}
	valid := set.Valid()
	if len(valid) != 1 || valid[0].ID != "v1" {
		t.Fatalf("Valid = %+v, want just v1", valid)
	}
}

// TestUnratedCountCountsOnlySeverityIssues pins that the unrated count used by
// summary surfaces reflects only severity problems, so a finding that merely
// lacks a title is not reported as unrated.
func TestUnratedCountCountsOnlySeverityIssues(t *testing.T) {
	set := Classify([]*database.Vulnerability{
		{ID: "v1", Title: "ok", Severity: "critical"},
		{ID: "v2", Title: "bad severity", Severity: "none"},
		{ID: "", Title: "no id", Severity: "low"},
	})
	if got := set.UnratedCount(); got != 1 {
		t.Fatalf("UnratedCount = %d, want 1", got)
	}
	if got := set.InvalidCount(); got != 2 {
		t.Fatalf("InvalidCount = %d, want 2", got)
	}
}

func TestSetSummaryIsBounded(t *testing.T) {
	items := make([]*database.Vulnerability, 0, 8)
	for i := 0; i < 8; i++ {
		items = append(items, &database.Vulnerability{ID: "v", Severity: "bogus"})
	}
	sum := Classify(items).Summary()
	if !strings.Contains(sum, "and 3 more") {
		t.Fatalf("summary should cap the list: %q", sum)
	}
}

func TestLoadPartitionsAndNeverHides(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "findings.db"), zap.NewNop())
	if err != nil {
		t.Fatalf("NewDB: %v", err)
	}
	defer db.Close()

	seed := []*database.Vulnerability{
		{ProjectID: "p1", Title: "Good", Severity: "high", Status: "confirmed"},
		{ProjectID: "p1", Title: "Bad severity", Severity: "none", Status: "confirmed"},
	}
	for _, v := range seed {
		if _, err := db.CreateVulnerability(v); err != nil {
			t.Fatalf("CreateVulnerability: %v", err)
		}
	}

	set, err := Load(db, database.VulnerabilityListFilter{ProjectID: "p1"}, database.RBACListAccess{Scope: database.RBACScopeAll})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(set.Items) != 2 {
		t.Fatalf("Items = %d, want 2", len(set.Items))
	}
	if set.InvalidCount() != 1 {
		t.Fatalf("InvalidCount = %d, want 1", set.InvalidCount())
	}
	if got := set.Valid(); len(got) != 1 || got[0].Title != "Good" {
		t.Fatalf("Valid = %+v", got)
	}
}

// TestLoadFailsClosedOnUnreadableRow covers the subtler fail-open: the store
// counts a finding it cannot decode (a corrupted or drifted value), so the
// reader sees a smaller — possibly empty, possibly "clean" — set. The gate must
// refuse rather than present the partial set.
func TestLoadFailsClosedOnUnreadableRow(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "unreadable.db"), zap.NewNop())
	if err != nil {
		t.Fatalf("NewDB: %v", err)
	}
	defer db.Close()

	if _, err := db.Exec(`
		INSERT INTO vulnerabilities (id, project_id, title, severity, status, cvss_score, created_at, updated_at)
		VALUES ('corrupt-1', 'p1', 'Corrupt score', 'critical', 'confirmed', 'not-a-number', datetime('now'), datetime('now'))`,
	); err != nil {
		t.Fatalf("insert: %v", err)
	}

	_, err = Load(db, database.VulnerabilityListFilter{ProjectID: "p1"}, database.RBACListAccess{Scope: database.RBACScopeAll})
	if err == nil {
		t.Fatal("a row that cannot be decoded must be an error, not a smaller set")
	}
	if !strings.Contains(err.Error(), "scan") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestLoadFailsClosed(t *testing.T) {
	if _, err := Load(nil, database.VulnerabilityListFilter{}, database.RBACListAccess{}); err == nil {
		t.Fatal("a nil database must be an error, not an empty result")
	}

	db, err := database.NewDB(filepath.Join(t.TempDir(), "closed.db"), zap.NewNop())
	if err != nil {
		t.Fatalf("NewDB: %v", err)
	}
	_ = db.Close()

	if _, err := Load(db, database.VulnerabilityListFilter{ProjectID: "p1"}, database.RBACListAccess{Scope: database.RBACScopeAll}); err == nil {
		t.Fatal("a read error must be returned, never converted to an empty set")
	}
}
