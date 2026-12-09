package database

import (
	"path/filepath"
	"testing"

	"go.uber.org/zap"
)

// TestSourceModelRoundTrip covers the finding-provenance column: the model id is
// recorded on create, survives get + list, is trimmed, and is immutable on
// update (an update must never wipe the provenance a finding was created with).
func TestSourceModelRoundTrip(t *testing.T) {
	db, err := NewDB(filepath.Join(t.TempDir(), "source_model.db"), zap.NewNop())
	if err != nil {
		t.Fatalf("NewDB: %v", err)
	}
	defer db.Close()

	vuln, err := db.CreateVulnerability(&Vulnerability{
		Title:       "inferred SQLi",
		Severity:    "high",
		Status:      "open",
		Confidence:  "high",
		SourceModel: "  gpt-4o-mini  ",
	})
	if err != nil {
		t.Fatalf("CreateVulnerability: %v", err)
	}
	if vuln.SourceModel != "gpt-4o-mini" {
		t.Fatalf("in-memory source model = %q, want trimmed", vuln.SourceModel)
	}

	got, err := db.GetVulnerability(vuln.ID)
	if err != nil {
		t.Fatalf("GetVulnerability: %v", err)
	}
	if got.SourceModel != "gpt-4o-mini" {
		t.Fatalf("source model = %q, want gpt-4o-mini", got.SourceModel)
	}

	listed, err := db.ListVulnerabilities(10, 0, VulnerabilityListFilter{})
	if err != nil {
		t.Fatalf("ListVulnerabilities: %v", err)
	}
	if len(listed) != 1 || listed[0].SourceModel != "gpt-4o-mini" {
		t.Fatalf("listed source model = %#v", listed)
	}

	// An update that does not carry the provenance must not erase it.
	got.Title = "inferred SQLi (edited)"
	got.SourceModel = ""
	if err := db.UpdateVulnerability(got.ID, got); err != nil {
		t.Fatalf("UpdateVulnerability: %v", err)
	}
	updated, err := db.GetVulnerability(got.ID)
	if err != nil {
		t.Fatalf("GetVulnerability after update: %v", err)
	}
	if updated.SourceModel != "gpt-4o-mini" {
		t.Fatalf("source model after update = %q, want it preserved", updated.SourceModel)
	}
}
