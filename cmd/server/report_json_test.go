package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kestrel/internal/publication"
	"kestrel/internal/report"
)

// TestRunExportJSONWritesCanonicalDocument pins that `kestrel export json`
// emits the versioned canonical document, and that re-exporting the same
// recorded state yields the same summary.
func TestRunExportJSONWritesCanonicalDocument(t *testing.T) {
	dir := t.TempDir()
	cfg, projID := seedBundleDB(t, dir, "Canonical")

	outFile := filepath.Join(dir, "report.json")
	if err := runExportJSON(cfg, projID, outFile, false, nil); err != nil {
		t.Fatalf("runExportJSON: %v", err)
	}
	raw, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("read report.json: %v", err)
	}
	doc, err := report.ParseDocument(raw)
	if err != nil {
		t.Fatalf("the exported document must parse back: %v", err)
	}
	if doc.SchemaVersion != report.ReportSchemaVersion {
		t.Fatalf("schema version = %q", doc.SchemaVersion)
	}
	if doc.Project.ID != projID {
		t.Fatalf("project id = %q, want %q", doc.Project.ID, projID)
	}
	if doc.Summary.Total != 1 || doc.Summary.High != 1 {
		t.Fatalf("summary = %+v", doc.Summary)
	}

	// A second export of the same committed state agrees on every count.
	outFile2 := filepath.Join(dir, "report-2.json")
	if err := runExportJSON(cfg, projID, outFile2, false, nil); err != nil {
		t.Fatalf("re-export: %v", err)
	}
	raw2, err := os.ReadFile(outFile2)
	if err != nil {
		t.Fatalf("read report-2.json: %v", err)
	}
	doc2, err := report.ParseDocument(raw2)
	if err != nil {
		t.Fatalf("re-parse: %v", err)
	}
	if doc2.Summary != doc.Summary {
		t.Fatalf("re-export drifted: %+v -> %+v", doc.Summary, doc2.Summary)
	}
}

// TestRunExportBundleEmitsCanonicalReportJSON pins that the evidence bundle
// publishes the canonical report document, that it is covered by the manifest,
// and that the bundle's Markdown agrees with it.
func TestRunExportBundleEmitsCanonicalReportJSON(t *testing.T) {
	dir := t.TempDir()
	cfg, projID := seedBundleDB(t, dir, "CanonicalBundle")
	outDir := filepath.Join(dir, "out")

	if err := runExportBundle(cfg, projID, outDir, false, false, false, "", nil); err != nil {
		t.Fatalf("runExportBundle: %v", err)
	}

	raw, err := os.ReadFile(filepath.Join(outDir, "report.json"))
	if err != nil {
		t.Fatalf("report.json missing from the bundle: %v", err)
	}
	doc, err := report.ParseDocument(raw)
	if err != nil {
		t.Fatalf("bundle report.json must parse back: %v", err)
	}
	if doc.SchemaVersion != report.ReportSchemaVersion {
		t.Fatalf("schema version = %q", doc.SchemaVersion)
	}
	if doc.Summary.Total != 1 {
		t.Fatalf("summary = %+v", doc.Summary)
	}

	// The Markdown and the JSON are rendered from one document, so their totals
	// cannot disagree.
	md, err := os.ReadFile(filepath.Join(outDir, "report.md"))
	if err != nil {
		t.Fatalf("report.md missing: %v", err)
	}
	if !strings.Contains(string(md), "| **Total** | **1** |") {
		t.Fatalf("markdown total disagrees with the canonical document:\n%s", md)
	}

	manifest, err := publication.Verify(outDir)
	if err != nil {
		t.Fatalf("bundle failed verification: %v", err)
	}
	covered := false
	for _, e := range manifest.Entries {
		if e.Path == "report.json" {
			covered = true
		}
	}
	if !covered {
		t.Fatalf("manifest does not cover report.json: %+v", manifest.Entries)
	}
}
