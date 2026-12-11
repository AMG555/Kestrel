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

func newDedupeDB(t *testing.T) (dbPath, projectID string) {
	t.Helper()
	dir := t.TempDir()
	dbPath = filepath.Join(dir, "dedupe.db")
	db, err := database.NewDB(dbPath, zap.NewNop())
	if err != nil {
		t.Fatalf("NewDB: %v", err)
	}
	defer db.Close()

	proj, err := db.CreateProject(&database.Project{Name: "Dedupe"})
	if err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	projectID = proj.ID

	for _, v := range []*database.Vulnerability{
		{
			ProjectID: proj.ID, Title: "/search has reflected XSS in the q parameter", CWE: "CWE-79",
			Target:   "https://app.example.test/search?q=",
			Evidence: "GET /search?q=<svg/onload=alert(1)>\nHTTP/1.1 200 OK\n<html>…<svg/onload=alert(1)>…",
			Severity: "high", Status: "confirmed",
		},
		{
			ProjectID: proj.ID, Title: "Reflected XSS via the q parameter on /search", CWE: "CWE-79",
			Target:   "https://app.example.test/search?q=",
			Evidence: "GET /search?q=<svg/onload=alert(1)> returns HTTP/1.1 200 OK with the payload reflected unencoded",
			Severity: "critical", Status: "suspected",
		},
		{
			ProjectID: proj.ID, Title: "Missing HSTS header", CWE: "CWE-319",
			Target: "https://app.example.test/", Evidence: "GET / has no Strict-Transport-Security header",
			Severity: "low", Status: "confirmed",
		},
	} {
		if _, err := db.CreateVulnerability(v); err != nil {
			t.Fatalf("CreateVulnerability: %v", err)
		}
	}
	return dbPath, projectID
}

func TestRunDedupeCommandJSON(t *testing.T) {
	dbPath, projID := newDedupeDB(t)
	cfg := &config.Config{}
	cfg.Database.Path = dbPath

	var out bytes.Buffer
	if err := runDedupeCommand(&out, dedupeCommandOptions{Project: projID, JSON: true}, cfg); err != nil {
		t.Fatalf("runDedupeCommand: %v", err)
	}
	var payload struct {
		Findings   int `json:"findings"`
		Duplicates int `json:"duplicates"`
		Clusters   []struct {
			Representative string         `json:"representative"`
			Members        []dedupeMember `json:"members"`
		} `json:"clusters"`
	}
	if err := json.Unmarshal(out.Bytes(), &payload); err != nil {
		t.Fatalf("decode JSON: %v\n%s", err, out.String())
	}
	if payload.Findings != 3 {
		t.Fatalf("findings = %d, want 3", payload.Findings)
	}
	if payload.Duplicates != 1 || len(payload.Clusters) != 1 || len(payload.Clusters[0].Members) != 2 {
		t.Fatalf("expected one 2-member cluster, got duplicates=%d clusters=%+v", payload.Duplicates, payload.Clusters)
	}
}

func TestRunDedupeCommandRequiresProject(t *testing.T) {
	cfg := &config.Config{}
	err := runDedupeCommand(&bytes.Buffer{}, dedupeCommandOptions{}, cfg)
	if err == nil || clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("want a usage error, got %v", err)
	}
}

func TestRunDedupeCommandTextStatesNoChange(t *testing.T) {
	dbPath, projID := newDedupeDB(t)
	cfg := &config.Config{}
	cfg.Database.Path = dbPath

	var out bytes.Buffer
	if err := runDedupeCommand(&out, dedupeCommandOptions{Project: projID, Candidates: true}, cfg); err != nil {
		t.Fatalf("runDedupeCommand: %v", err)
	}
	text := out.String()
	if !strings.Contains(text, "duplicate cluster") || !strings.Contains(text, "Nothing was merged") {
		t.Fatalf("unexpected output: %s", text)
	}
}
