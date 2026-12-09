package database

import (
	"path/filepath"
	"testing"

	"go.uber.org/zap"
)

// TestConfidenceRoundTrip covers the analysis-only confidence field: it is a
// closed vocabulary (low/medium/high), survives create + list + update, and an
// unrecognised value is normalized away rather than stored as free text.
func TestConfidenceRoundTrip(t *testing.T) {
	db, err := NewDB(filepath.Join(t.TempDir(), "confidence.db"), zap.NewNop())
	if err != nil {
		t.Fatalf("NewDB: %v", err)
	}
	defer db.Close()

	vuln, err := db.CreateVulnerability(&Vulnerability{
		Title:      "analysis-only SQLi",
		Severity:   "high",
		Status:     "open",
		Confidence: "MEDIUM", // case-insensitive input
	})
	if err != nil {
		t.Fatalf("CreateVulnerability: %v", err)
	}

	got, err := db.GetVulnerability(vuln.ID)
	if err != nil {
		t.Fatalf("GetVulnerability: %v", err)
	}
	if got.Confidence != "medium" {
		t.Fatalf("confidence = %q, want medium", got.Confidence)
	}

	listed, err := db.ListVulnerabilities(10, 0, VulnerabilityListFilter{})
	if err != nil {
		t.Fatalf("ListVulnerabilities: %v", err)
	}
	if len(listed) != 1 || listed[0].Confidence != "medium" {
		t.Fatalf("listed confidence = %#v, want medium", listed)
	}

	got.Confidence = "high"
	if err := db.UpdateVulnerability(got.ID, got); err != nil {
		t.Fatalf("UpdateVulnerability: %v", err)
	}
	updated, err := db.GetVulnerability(got.ID)
	if err != nil {
		t.Fatalf("GetVulnerability after update: %v", err)
	}
	if updated.Confidence != "high" {
		t.Fatalf("updated confidence = %q, want high", updated.Confidence)
	}

	// Out-of-vocabulary input is normalized to empty, not persisted verbatim.
	updated.Confidence = "certain"
	if err := db.UpdateVulnerability(updated.ID, updated); err != nil {
		t.Fatalf("UpdateVulnerability (invalid): %v", err)
	}
	cleared, err := db.GetVulnerability(updated.ID)
	if err != nil {
		t.Fatalf("GetVulnerability (invalid): %v", err)
	}
	if cleared.Confidence != "" {
		t.Fatalf("invalid confidence = %q, want empty", cleared.Confidence)
	}
}
