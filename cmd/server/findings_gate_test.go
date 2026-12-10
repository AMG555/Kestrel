package main

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"kestrel/internal/config"
	"kestrel/internal/database"
)

// TestRunExportSarifFailsClosedOnInvalidFindings pins the fail-closed gate: a
// finding whose severity is outside the closed vocabulary cannot be gated on, so
// with -sarif-fail-on set the export must error instead of passing the build.
func TestRunExportSarifFailsClosedOnInvalidFindings(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "gate.db")
	db, err := database.NewDB(dbPath, zap.NewNop())
	if err != nil {
		t.Fatalf("NewDB: %v", err)
	}
	proj, err := db.CreateProject(&database.Project{Name: "Gate"})
	if err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	if _, err := db.CreateVulnerability(&database.Vulnerability{
		ProjectID: proj.ID, Title: "Unrated", Severity: "none", Status: "confirmed",
	}); err != nil {
		t.Fatalf("CreateVulnerability: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	cfg := &config.Config{}
	cfg.Database.Path = dbPath
	out := filepath.Join(dir, "out.sarif")

	// Without a gate the export still succeeds and reports every finding.
	if err := runExportSarif(cfg, proj.ID, out, "", false, false, false, false, false, nil); err != nil {
		t.Fatalf("export without a gate should succeed: %v", err)
	}

	// With a gate, an invalid finding is a hard error rather than a silent pass.
	err = runExportSarif(cfg, proj.ID, out, "critical", false, false, false, false, false, nil)
	if err == nil {
		t.Fatal("gating on invalid findings must fail closed")
	}
	if !strings.Contains(err.Error(), "refusing to gate") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func newStaleFindingDB(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "decay.db")
	db, err := database.NewDB(dbPath, zap.NewNop())
	if err != nil {
		t.Fatalf("NewDB: %v", err)
	}
	proj, err := db.CreateProject(&database.Project{Name: "Decay"})
	if err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	vuln, err := db.CreateVulnerability(&database.Vulnerability{
		ProjectID: proj.ID, Title: "Old critical", Severity: "critical", Status: "confirmed",
	})
	if err != nil {
		t.Fatalf("CreateVulnerability: %v", err)
	}
	// CreateVulnerability stamps UpdatedAt=now, so age the finding by hand.
	old := time.Now().UTC().Add(-400 * 24 * time.Hour)
	if _, err := db.Exec(`UPDATE vulnerabilities SET created_at=?, updated_at=? WHERE id=?`, old, old, vuln.ID); err != nil {
		t.Fatalf("age finding: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	return dbPath, proj.ID
}

// TestRunExportSarifIgnoreStaleOnlyWhenAsked pins the decay side of the CI gate:
// a stale finding still trips -sarif-fail-on by default, and only an explicit
// -sarif-ignore-stale (under an enabled relevance policy) lets age stop it. The
// finding is exported in both cases.
func TestRunExportSarifIgnoreStaleOnlyWhenAsked(t *testing.T) {
	dbPath, projID := newStaleFindingDB(t)
	dir := filepath.Dir(dbPath)
	out := filepath.Join(dir, "out.sarif")

	cfg := &config.Config{}
	cfg.Database.Path = dbPath

	// Default: stale evidence does not exempt the finding from the gate.
	if err := runExportSarif(cfg, projID, out, "high", false, false, false, false, false, nil); err == nil {
		t.Fatal("a stale critical finding must still trip the gate by default")
	} else if !strings.Contains(err.Error(), "quality gate failed") {
		t.Fatalf("want the quality-gate error, got: %v", err)
	}

	// Explicit policy: stale evidence is exported and flagged, but no longer gates.
	if err := runExportSarif(cfg, projID, out, "high", false, false, false, false, true, nil); err != nil {
		t.Fatalf("-sarif-ignore-stale under an enabled policy must not gate: %v", err)
	}
}

// TestRunExportSarifIgnoreStaleRefusesWhenDecayOff: if the operator asks for a
// policy that is not in effect, the gate must say so rather than pass a build it
// did not evaluate.
func TestRunExportSarifIgnoreStaleRefusesWhenDecayOff(t *testing.T) {
	dbPath, projID := newStaleFindingDB(t)
	dir := filepath.Dir(dbPath)

	cfg := &config.Config{}
	cfg.Database.Path = dbPath
	off := false
	cfg.FindingRelevance.Enabled = &off

	err := runExportSarif(cfg, projID, filepath.Join(dir, "out.sarif"), "high", false, true, false, false, true, nil)
	if err == nil {
		t.Fatal("ignore-stale with decay disabled must fail closed")
	}
	if !strings.Contains(err.Error(), "cannot honour -sarif-ignore-stale") {
		t.Fatalf("unexpected error: %v", err)
	}
}
