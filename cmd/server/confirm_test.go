package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"kestrel/internal/clierr"
	"kestrel/internal/config"
	"kestrel/internal/database"

	"go.uber.org/zap"
)

func newConfirmDB(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "confirm.db")
	db, err := database.NewDB(dbPath, zap.NewNop())
	if err != nil {
		t.Fatalf("NewDB: %v", err)
	}
	defer db.Close()

	proj, err := db.CreateProject(&database.Project{Name: "Confirm"})
	if err != nil {
		t.Fatalf("CreateProject: %v", err)
	}

	supported, err := db.CreateVulnerability(&database.Vulnerability{
		ProjectID:      proj.ID,
		Title:          "/search has reflected XSS",
		Severity:       "high",
		Status:         "confirmed",
		Target:         "https://app.example.test/search?q=",
		Evidence:       "GET /search?q=<svg/onload=alert(1)>\nHTTP/1.1 200 OK\n<html>…<svg/onload=alert(1)>…",
		ReproSteps:     "1. Open the URL. 2. Observe the alert.",
		Impact:         "Session theft via script execution.",
		Recommendation: "Encode output.",
		Confidence:     "high",
	})
	if err != nil {
		t.Fatalf("CreateVulnerability supported: %v", err)
	}
	if _, err := db.SaveVerification(&database.FindingVerification{VulnerabilityID: supported.ID, ProjectID: proj.ID, Verdict: "verified", Method: "oracle"}); err != nil {
		t.Fatalf("SaveVerification: %v", err)
	}

	// A bare claim: no evidence, no reproduction, no oracle signal.
	if _, err := db.CreateVulnerability(&database.Vulnerability{
		ProjectID: proj.ID, Title: "Possible IDOR", Severity: "medium", Status: "suspected",
	}); err != nil {
		t.Fatalf("CreateVulnerability bare: %v", err)
	}
	return dbPath, proj.ID
}

func TestRunConfirmCommandJSONOverProject(t *testing.T) {
	dbPath, projID := newConfirmDB(t)
	cfg := &config.Config{}
	cfg.Database.Path = dbPath

	var out bytes.Buffer
	if err := runConfirmCommand(&out, confirmCommandOptions{Project: projID, JSON: true}, cfg); err != nil {
		t.Fatalf("runConfirmCommand: %v", err)
	}
	var payload struct {
		Findings int            `json:"findings"`
		Verdicts map[string]int `json:"verdicts"`
		Results  []struct {
			Verdict    string `json:"verdict"`
			Confidence string `json:"confidence"`
		} `json:"results"`
	}
	if err := json.Unmarshal(out.Bytes(), &payload); err != nil {
		t.Fatalf("decode JSON: %v\n%s", err, out.String())
	}
	if payload.Findings != 2 {
		t.Fatalf("findings = %d, want 2", payload.Findings)
	}
	if payload.Verdicts["confirmed"] != 1 || payload.Verdicts["unresolved"] != 1 {
		t.Fatalf("verdicts = %v, want confirmed=1 unresolved=1", payload.Verdicts)
	}
	if payload.Verdicts["refuted"] != 0 {
		t.Fatalf("a silent claim was refuted: %v", payload.Verdicts)
	}
}

func TestRunConfirmCommandRecordsVerdict(t *testing.T) {
	dbPath, projID := newConfirmDB(t)
	cfg := &config.Config{}
	cfg.Database.Path = dbPath

	var out bytes.Buffer
	if err := runConfirmCommand(&out, confirmCommandOptions{Project: projID, Record: true}, cfg); err != nil {
		t.Fatalf("runConfirmCommand: %v", err)
	}
	if !strings.Contains(out.String(), "CONFIRMED") || !strings.Contains(out.String(), "[recorded]") {
		t.Fatalf("unexpected output: %s", out.String())
	}

	verification := readConfirmDB(t, dbPath, projID)
	if verification == 0 {
		t.Fatal("no confirmation verification was persisted")
	}
}

func TestRunConfirmCommandSingleVulnerabilityAndUsage(t *testing.T) {
	dbPath, projID := newConfirmDB(t)
	cfg := &config.Config{}
	cfg.Database.Path = dbPath

	// Look up the supported finding's id via the project's verification map.
	db, err := database.NewDB(dbPath, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	list, err := db.ListVulnerabilities(10, 0, database.VulnerabilityListFilter{ProjectID: projID})
	if err != nil {
		t.Fatal(err)
	}
	var supportedID string
	for _, v := range list {
		if v.Title == "/search has reflected XSS" {
			supportedID = v.ID
		}
	}
	db.Close()

	var out bytes.Buffer
	if err := runConfirmCommand(&out, confirmCommandOptions{Vulnerability: supportedID}, cfg); err != nil {
		t.Fatalf("single finding: %v", err)
	}
	if !strings.Contains(out.String(), "CONFIRMED") {
		t.Fatalf("unexpected output: %s", out.String())
	}

	// Neither a project nor a vuln id is a usage error.
	err = runConfirmCommand(&out, confirmCommandOptions{}, cfg)
	if err == nil || clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("want a usage error, got %v", err)
	}
}

func readConfirmDB(t *testing.T, dbPath, projectID string) int {
	t.Helper()
	db, err := database.NewDB(dbPath, zap.NewNop())
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer db.Close()
	list, err := db.ListVerifications(projectID)
	if err != nil {
		t.Fatalf("ListVerifications: %v", err)
	}
	count := 0
	for _, v := range list {
		if v.Method == "confirmation-agent" {
			count++
		}
	}
	return count
}
