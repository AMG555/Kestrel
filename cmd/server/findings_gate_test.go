package main

import (
	"path/filepath"
	"strings"
	"testing"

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
	if err := runExportSarif(cfg, proj.ID, out, "", false, false, false, false, nil); err != nil {
		t.Fatalf("export without a gate should succeed: %v", err)
	}

	// With a gate, an invalid finding is a hard error rather than a silent pass.
	err = runExportSarif(cfg, proj.ID, out, "critical", false, false, false, false, nil)
	if err == nil {
		t.Fatal("gating on invalid findings must fail closed")
	}
	if !strings.Contains(err.Error(), "refusing to gate") {
		t.Fatalf("unexpected error: %v", err)
	}
}
