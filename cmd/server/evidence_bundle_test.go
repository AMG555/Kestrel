package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"kestrel/internal/config"
	"kestrel/internal/database"
	"kestrel/internal/evidence"
	"kestrel/internal/publication"
	"kestrel/internal/reportcheckpoint"
)

// seedBundleDB creates a project with one confirmed finding and returns a config
// pointing at it, so a bundle can be assembled and re-cut deterministically.
func seedBundleDB(t *testing.T, dir, title string) (*config.Config, string) {
	t.Helper()
	dbPath := filepath.Join(dir, title+".db")
	db, err := database.NewDB(dbPath, zap.NewNop())
	if err != nil {
		t.Fatalf("NewDB: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	proj, err := db.CreateProject(&database.Project{Name: "Bundle"})
	if err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	if _, err := db.CreateVulnerability(&database.Vulnerability{
		ProjectID: proj.ID, Title: title, Severity: "high", Status: "confirmed",
	}); err != nil {
		t.Fatalf("CreateVulnerability: %v", err)
	}
	cfg := &config.Config{}
	cfg.Database.Path = dbPath
	return cfg, proj.ID
}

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

	if err := runExportBundle(cfg, proj.ID, outDir, false, false, false, "", nil); err != nil {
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

	err = runExportBundle(cfg, proj.ID, outDir, false, false, false, "", nil)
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

// TestRunExportBundleWritesCheckpoint pins that publishing records a report
// checkpoint that content-addresses the publication it pins, and that a re-drive
// of the same bytes leaves that checkpoint untouched (idempotent).
func TestRunExportBundleWritesCheckpoint(t *testing.T) {
	dir := t.TempDir()
	cfg, projID := seedBundleDB(t, dir, "First")
	outDir := filepath.Join(dir, "out")

	if err := runExportBundle(cfg, projID, outDir, false, false, false, "", nil); err != nil {
		t.Fatalf("runExportBundle: %v", err)
	}
	manifest, err := publication.Verify(outDir)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	cp, err := reportcheckpoint.Load(reportcheckpoint.Path(outDir))
	if err != nil {
		t.Fatalf("load checkpoint: %v", err)
	}
	if cp.Sequence != 1 || cp.AncestorDigest != "" {
		t.Fatalf("first checkpoint must be genesis: %+v", cp)
	}
	if cp.ManifestDigest != manifest.Digest {
		t.Fatalf("checkpoint pins %s, bundle is %s", cp.ManifestDigest, manifest.Digest)
	}

	// Advance the wall clock past the next whole-second boundary. The reference
	// instant must come from committed state, not wall-clock time, or this
	// re-drive would produce different artifact bytes and conflict-fail.
	if wait := time.Until(time.Now().UTC().Truncate(time.Second).Add(1050 * time.Millisecond)); wait > 0 {
		time.Sleep(wait)
	}
	// Idempotent re-drive: same bytes, same checkpoint.
	if err := runExportBundle(cfg, projID, outDir, false, false, false, "", nil); err != nil {
		t.Fatalf("re-drive: %v", err)
	}
	again, err := reportcheckpoint.Load(reportcheckpoint.Path(outDir))
	if err != nil {
		t.Fatalf("reload checkpoint: %v", err)
	}
	if again.Digest != cp.Digest || again.Sequence != cp.Sequence {
		t.Fatalf("idempotent re-drive changed the checkpoint: %+v -> %+v", cp, again)
	}
}

// TestRunExportBundleForcedRecutChainsCheckpoint pins that a forced re-cut with
// different content advances the lineage: the new checkpoint pins the new
// manifest and names the previous checkpoint as its ancestor.
func TestRunExportBundleForcedRecutChainsCheckpoint(t *testing.T) {
	dir := t.TempDir()
	cfgA, projA := seedBundleDB(t, dir, "Alpha")
	outDir := filepath.Join(dir, "out")
	if err := runExportBundle(cfgA, projA, outDir, false, false, false, "", nil); err != nil {
		t.Fatalf("first publish: %v", err)
	}
	first, err := reportcheckpoint.Load(reportcheckpoint.Path(outDir))
	if err != nil {
		t.Fatalf("load first checkpoint: %v", err)
	}

	// A different project yields different artifact bytes, so the re-cut forces.
	cfgB, projB := seedBundleDB(t, dir, "Bravo")
	if err := runExportBundle(cfgB, projB, outDir, false, true, false, "", nil); err != nil {
		t.Fatalf("forced re-cut: %v", err)
	}
	second, err := reportcheckpoint.Load(reportcheckpoint.Path(outDir))
	if err != nil {
		t.Fatalf("load second checkpoint: %v", err)
	}
	if second.Sequence != 2 || second.AncestorDigest != first.Digest {
		t.Fatalf("re-cut did not chain: first %+v, second %+v", first, second)
	}
	if err := reportcheckpoint.VerifyChain([]reportcheckpoint.Checkpoint{first, second}); err != nil {
		t.Fatalf("re-cut lineage is not coherent: %v", err)
	}
}

// TestRunVerifyBundleChecksLineage pins that verification fails when a bundle's
// checkpoint pins a different publication than the one on disk, and that an
// external ancestor makes the two bundles an unbroken chain only when it is the
// true predecessor.
func TestRunVerifyBundleChecksLineage(t *testing.T) {
	dir := t.TempDir()
	// Bundle A: the predecessor.
	cfgA, projA := seedBundleDB(t, dir, "Alpha")
	outA := filepath.Join(dir, "a")
	if err := runExportBundle(cfgA, projA, outA, false, false, false, "", nil); err != nil {
		t.Fatalf("publish A: %v", err)
	}
	cpA := reportcheckpoint.Path(outA)

	// Bundle B explicitly descends from A.
	cfgB, projB := seedBundleDB(t, dir, "Bravo")
	outB := filepath.Join(dir, "b")
	if err := runExportBundle(cfgB, projB, outB, false, false, false, cpA, nil); err != nil {
		t.Fatalf("publish B with ancestor: %v", err)
	}
	if err := runVerifyBundle(outB, cpA); err != nil {
		t.Fatalf("B should verify as descending from A: %v", err)
	}

	// Verifying B against an unrelated predecessor must fail.
	cfgC, projC := seedBundleDB(t, dir, "Charlie")
	outC := filepath.Join(dir, "c")
	if err := runExportBundle(cfgC, projC, outC, false, false, false, "", nil); err != nil {
		t.Fatalf("publish C: %v", err)
	}
	if err := runVerifyBundle(outB, reportcheckpoint.Path(outC)); err == nil {
		t.Fatal("B verified against the wrong ancestor")
	}

	// A validly-formed checkpoint that pins a different publication must still
	// fail verification: a self-consistent link is not the same as the right one.
	forged, err := reportcheckpoint.Next(nil, 1, strings.Repeat("0", 64))
	if err != nil {
		t.Fatalf("build forged checkpoint: %v", err)
	}
	if err := reportcheckpoint.Write(reportcheckpoint.Path(outB), forged); err != nil {
		t.Fatalf("write forged checkpoint: %v", err)
	}
	if err := runVerifyBundle(outB, ""); err == nil {
		t.Fatal("verify accepted a checkpoint that does not pin the bundle")
	}
}
