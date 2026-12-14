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

func TestRunEvidenceCommandListAndVerify(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "evidence-cli.db")
	db, err := database.NewDB(dbPath, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	conv, err := db.CreateConversation("evidence", database.ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	vuln, err := db.CreateVulnerability(&database.Vulnerability{
		ConversationID: conv.ID,
		Title:          "Exposed .git",
		Severity:       "medium",
		Status:         "open",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.AddFindingEvidence(&database.FindingEvidence{
		VulnerabilityID: vuln.ID,
		Kind:            "output",
		Role:            "proof",
		Content:         "200 OK\nrefs/heads/main",
	}); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{}
	cfg.Database.Path = dbPath

	var out bytes.Buffer
	if err := runEvidenceCommand(&out, evidenceCommandOptions{Action: "list", Vulnerability: vuln.ID}, cfg); err != nil {
		t.Fatalf("list: %v", err)
	}
	if !strings.Contains(out.String(), "1 of 1 verified") {
		t.Fatalf("list output = %s", out.String())
	}
	if !strings.Contains(out.String(), "proof") {
		t.Fatalf("list did not name the role: %s", out.String())
	}

	// JSON mode carries the verification result.
	out.Reset()
	if err := runEvidenceCommand(&out, evidenceCommandOptions{Action: "list", Vulnerability: vuln.ID, JSON: true}, cfg); err != nil {
		t.Fatalf("list json: %v", err)
	}
	var decoded struct {
		Count     int `json:"count"`
		Artifacts []struct {
			Verified bool `json:"verified"`
			Kind     string
		} `json:"artifacts"`
	}
	if err := json.Unmarshal(out.Bytes(), &decoded); err != nil {
		t.Fatalf("decode json: %v (%s)", err, out.String())
	}
	if decoded.Count != 1 || len(decoded.Artifacts) != 1 || !decoded.Artifacts[0].Verified {
		t.Fatalf("json evidence = %+v", decoded)
	}

	// Tamper with the stored bytes directly; verify must fail closed.
	if _, err := db.Exec(`UPDATE finding_evidence SET content = content || '!' WHERE vulnerability_id = ?`, vuln.ID); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	err = runEvidenceCommand(&out, evidenceCommandOptions{Action: "verify", Vulnerability: vuln.ID}, cfg)
	if err == nil {
		t.Fatal("verify passed a tampered artifact")
	}
	if clierr.CodeOf(err) != clierr.CodeRuntime {
		t.Fatalf("verify error code = %v, want runtime", clierr.CodeOf(err))
	}
	if !strings.Contains(out.String(), "UNVERIFIED") {
		t.Fatalf("verify output did not flag the artifact: %s", out.String())
	}
}

func TestRunEvidenceCommandUsageErrors(t *testing.T) {
	cfg := &config.Config{}
	var out bytes.Buffer
	if err := runEvidenceCommand(&out, evidenceCommandOptions{Action: "frobnicate", Vulnerability: "v1"}, cfg); err == nil || clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("unknown action: err=%v", err)
	}
	if err := runEvidenceCommand(&out, evidenceCommandOptions{Action: "list"}, cfg); err == nil || clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("missing id: err=%v", err)
	}
}
