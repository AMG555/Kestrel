package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.uber.org/zap"

	"kestrel/internal/config"
	"kestrel/internal/database"
	"kestrel/internal/evidence"
	"kestrel/internal/publication"
)

// TestRunExportBundleAssemblesCommittedEvidence pins that the published bundle
// is assembled from committed state and records that state: evidence.json names
// the exact finding set (with a content address) and the manifest covers it.
func TestRunExportBundleAssemblesCommittedEvidence(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "bundle.db")
	db, err := database.NewDB(dbPath, zap.NewNop())
	if err != nil {
		t.Fatalf("NewDB: %v", err)
	}
	proj, err := db.CreateProject(&database.Project{Name: "Bundle"})
	if err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	if _, err := db.CreateVulnerability(&database.Vulnerability{
		ProjectID: proj.ID, Title: "Open redirect", Severity: "high", Status: "confirmed",
	}); err != nil {
		t.Fatalf("CreateVulnerability: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	cfg := &config.Config{}
	cfg.Database.Path = dbPath
	outDir := filepath.Join(dir, "out")

	if err := runExportBundle(cfg, proj.ID, outDir, false, false, false, nil); err != nil {
		t.Fatalf("runExportBundle: %v", err)
	}

	raw, err := os.ReadFile(filepath.Join(outDir, "evidence.json"))
	if err != nil {
		t.Fatalf("evidence.json missing: %v", err)
	}
	var sum evidence.Summary
	if err := json.Unmarshal(raw, &sum); err != nil {
		t.Fatalf("evidence.json is not valid JSON: %v", err)
	}
	if sum.Findings != 1 {
		t.Fatalf("evidence summary findings = %d, want 1", sum.Findings)
	}
	if !strings.HasPrefix(sum.Digest, "sha256:") {
		t.Fatalf("evidence summary digest = %q, want a content address", sum.Digest)
	}

	// The published manifest must cover the evidence summary like every other
	// artifact, and the whole set must still verify.
	manifest, err := publication.Verify(outDir)
	if err != nil {
		t.Fatalf("published bundle failed verification: %v", err)
	}
	found := false
	for _, e := range manifest.Entries {
		if e.Path == "evidence.json" {
			found = true
		}
	}
	if !found {
		t.Fatalf("manifest does not cover evidence.json: %+v", manifest.Entries)
	}
}

// TestRunExportBundleFailsClosedOnUnreadableEvidence pins the class failure: a
// store the reader cannot fully decode must not be published as a
// clean-looking bundle, and nothing is written to the destination.
func TestRunExportBundleFailsClosedOnUnreadableEvidence(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "bundle.db")
	db, err := database.NewDB(dbPath, zap.NewNop())
	if err != nil {
		t.Fatalf("NewDB: %v", err)
	}
	proj, err := db.CreateProject(&database.Project{Name: "Bundle"})
	if err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	if _, err := db.CreateVulnerability(&database.Vulnerability{
		ProjectID: proj.ID, Title: "Readable", Severity: "high", Status: "confirmed",
	}); err != nil {
		t.Fatalf("CreateVulnerability: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO vulnerabilities (id, project_id, title, severity, status, cvss_score, created_at, updated_at)
		VALUES ('corrupt-1', ?, 'Corrupt', 'critical', 'confirmed', 'not-a-number', datetime('now'), datetime('now'))`, proj.ID); err != nil {
		t.Fatalf("seed corrupt row: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	cfg := &config.Config{}
	cfg.Database.Path = dbPath
	outDir := filepath.Join(dir, "out")

	err = runExportBundle(cfg, proj.ID, outDir, false, false, false, nil)
	if err == nil {
		t.Fatal("a bundle assembled from unreadable evidence must fail closed")
	}
	if !strings.Contains(err.Error(), "committed evidence") {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(outDir, publication.ManifestFilename)); statErr == nil {
		t.Fatal("no bundle may be published from unreadable evidence")
	}
}
