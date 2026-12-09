package report

import (
	"testing"

	"kestrel/internal/database"
)

func TestSARIFSuppressions(t *testing.T) {
	vuln := &database.Vulnerability{
		ID:       "v-1",
		Title:    "Reflected XSS in search",
		Type:     "CWE-79",
		Severity: "high",
		Target:   "app/search.go:42",
		Status:   "confirmed",
	}

	// Unsuppressed: no suppressions emitted, gate would fire.
	plain := GenerateSARIF([]*database.Vulnerability{vuln}, "test")
	if len(plain.Runs[0].Results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(plain.Runs[0].Results))
	}
	if len(plain.Runs[0].Results[0].Suppressions) != 0 {
		t.Fatalf("expected no suppressions, got %+v", plain.Runs[0].Results[0].Suppressions)
	}

	// Suppressed by the stable fingerprint.
	fp := FindingFingerprint(vuln)
	if fp == "" {
		t.Fatal("fingerprint must not be empty")
	}
	suppressed := GenerateSARIFReport([]*database.Vulnerability{vuln}, RunOptions{
		ToolVersion:  "test",
		Suppressions: map[string]string{fp: "confirmed false positive by triage"},
	})
	got := suppressed.Runs[0].Results[0]
	if len(got.Suppressions) != 1 {
		t.Fatalf("expected 1 suppression, got %+v", got.Suppressions)
	}
	if got.Suppressions[0].Kind != "external" || got.Suppressions[0].Status != "accepted" {
		t.Fatalf("unexpected suppression shape: %+v", got.Suppressions[0])
	}
	if got.Suppressions[0].Justification == "" {
		t.Fatal("suppression justification must be preserved")
	}
	if got.PartialFingerprints[FingerprintKey] != fp {
		t.Fatalf("result fingerprint %q != FindingFingerprint %q", got.PartialFingerprints[FingerprintKey], fp)
	}
}

func TestFindingFingerprint_StableAcrossVolatileFields(t *testing.T) {
	a := &database.Vulnerability{ID: "1", Title: "SQLi", Type: "CWE-89", Target: "db/query.go:10"}
	b := &database.Vulnerability{ID: "2", Title: "SQLi", Type: "CWE-89", Target: "db/query.go:10"}
	if FindingFingerprint(a) != FindingFingerprint(b) {
		t.Fatal("fingerprint must not depend on the volatile ID")
	}
	if FindingFingerprint(nil) != "" {
		t.Fatal("nil finding must yield empty fingerprint")
	}
}
