package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"go.uber.org/zap"

	"kestrel/internal/authorization"
	"kestrel/internal/config"
	"kestrel/internal/database"
	"kestrel/internal/report"
)

// TestRunExportPDFWritesPrintableReport pins the deliverable: `kestrel export
// pdf` lays out the same fail-closed finding set as the Markdown report into a
// valid PDF, names an out-of-vocabulary severity Unrated rather than inventing a
// band, and records the governing authorization receipt.
func TestRunExportPDFWritesPrintableReport(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "pdf.db")
	db, err := database.NewDB(dbPath, zap.NewNop())
	if err != nil {
		t.Fatalf("NewDB: %v", err)
	}
	proj, err := db.CreateProject(&database.Project{Name: "Acme"})
	if err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	if _, err := db.CreateVulnerability(&database.Vulnerability{
		ProjectID: proj.ID, Title: "Reflected XSS on /search", Severity: "high", Status: "confirmed",
		Target: "https://example.test/search?q=", Description: "Reflected XSS in the search parameter.",
		Recommendation: "Contextually encode the parameter.",
	}); err != nil {
		t.Fatalf("CreateVulnerability: %v", err)
	}
	if _, err := db.CreateVulnerability(&database.Vulnerability{
		ProjectID: proj.ID, Title: "Odd finding", Severity: "none", Status: "suspected",
	}); err != nil {
		t.Fatalf("CreateVulnerability: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	cfg := &config.Config{}
	cfg.Database.Path = dbPath
	out := filepath.Join(dir, "report.pdf")

	evidence := &report.AuthorizationEvidence{
		Receipt: &authorization.Receipt{ID: "rcpt-1", AuthorizedBy: "Alice"},
		Verdict: authorization.Verdict{OK: true, Status: authorization.StatusAuthorized, Reason: "in force"},
	}
	if err := runExportPDF(cfg, proj.ID, out, evidence); err != nil {
		t.Fatalf("runExportPDF: %v", err)
	}

	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("read output: %v", err)
	}
	if !bytes.HasPrefix(data, []byte("%PDF-1.4")) {
		t.Fatalf("output is not a PDF: %q", data[:min(12, len(data))])
	}
	if !bytes.HasSuffix(data, []byte("%%EOF\n")) {
		t.Fatal("PDF is missing its EOF trailer")
	}
	for _, want := range []string{
		"Acme",
		"Reflected XSS on /search",
		"HIGH - Reflected XSS on /search",
		"Unrated: 1",
		"rcpt-1",
	} {
		if !bytes.Contains(data, []byte(want)) {
			t.Fatalf("PDF is missing %q", want)
		}
	}
}

// TestRunExportPDFEmptyProjectStillRenders: a project with no findings must still
// produce a valid, honest deliverable rather than an error or a blank file.
func TestRunExportPDFEmptyProjectStillRenders(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "empty.db")
	db, err := database.NewDB(dbPath, zap.NewNop())
	if err != nil {
		t.Fatalf("NewDB: %v", err)
	}
	proj, err := db.CreateProject(&database.Project{Name: "Empty"})
	if err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	cfg := &config.Config{}
	cfg.Database.Path = dbPath
	out := filepath.Join(dir, "empty.pdf")
	if err := runExportPDF(cfg, proj.ID, out, nil); err != nil {
		t.Fatalf("runExportPDF: %v", err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("read output: %v", err)
	}
	if !bytes.Contains(data, []byte("No findings recorded.")) {
		t.Fatal("an empty report should say there are no findings")
	}
}
