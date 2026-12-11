package app

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"kestrel/internal/database"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"

	"go.uber.org/zap"
)

func TestConfirmFindingToolNegotiatesRecordedFinding(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "confirm-tool.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	proj, err := db.CreateProject(&database.Project{Name: "Confirm"})
	if err != nil {
		t.Fatal(err)
	}
	conv, err := db.CreateConversation("confirm", database.ConversationCreateMeta{ProjectID: proj.ID})
	if err != nil {
		t.Fatal(err)
	}
	vuln, err := db.CreateVulnerability(&database.Vulnerability{
		ConversationID: conv.ID,
		ProjectID:      proj.ID,
		Title:          "/api/login has SQL Injection",
		Severity:       "high",
		Status:         "confirmed",
		Target:         "https://app.example.test/api/login",
		Evidence:       "POST /api/login\nuser=admin' OR 1=1--\nHTTP/1.1 200 OK\n{\"role\":\"admin\"}",
		ReproSteps:     "1. POST the payload. 2. Observe the admin session is returned.",
		Impact:         "Authentication bypass.",
		Recommendation: "Use parameterized queries.",
		Confidence:     "high",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.SaveVerification(&database.FindingVerification{
		VulnerabilityID: vuln.ID, ProjectID: proj.ID, Verdict: "verified", Method: "oracle",
	}); err != nil {
		t.Fatal(err)
	}

	server := mcp.NewServer(zap.NewNop())
	registerConfirmTools(server, db, zap.NewNop())

	ctx := mcp.WithMCPConversationID(context.Background(), conv.ID)
	result, _, err := server.CallTool(ctx, builtin.ToolConfirmFinding, map[string]interface{}{
		"vulnerability_id": vuln.ID,
		"record":           true,
	})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("confirm call result=%#v err=%v", result, err)
	}
	text := toolResultText(result)
	if !strings.Contains(text, "CONFIRMED") {
		t.Fatalf("a fully supported finding was not confirmed: %s", text)
	}
	if !strings.Contains(text, "Recorded") {
		t.Fatalf("record=true did not report recording: %s", text)
	}

	latest, err := db.GetLatestVerification(vuln.ID)
	if err != nil || latest == nil {
		t.Fatalf("GetLatestVerification: %#v err=%v", latest, err)
	}
	if latest.Method != confirmationMethod || latest.Verdict != "verified" {
		t.Fatalf("recorded verification = %+v, want method=%s verdict=verified", latest, confirmationMethod)
	}

	// A verdict is a second opinion: it never mutates the finding.
	after, err := db.GetVulnerability(vuln.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.Severity != vuln.Severity || after.Status != vuln.Status || after.Target != vuln.Target {
		t.Fatalf("negotiation mutated the finding: before=%+v after=%+v", vuln, after)
	}
}

func TestConfirmFindingToolInlineAndSilenceNeverRefutes(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "confirm-inline.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	server := mcp.NewServer(zap.NewNop())
	registerConfirmTools(server, db, zap.NewNop())
	ctx := context.Background()

	// A claim with a title but no evidence or reproduction is unresolved, not
	// refuted, and it is not reported as an error.
	result, _, err := server.CallTool(ctx, builtin.ToolConfirmFinding, map[string]interface{}{
		"title": "Guessed issue", "severity": "high", "target": "https://x.test/y",
	})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("inline call result=%#v err=%v", result, err)
	}
	text := toolResultText(result)
	if !strings.Contains(text, "UNRESOLVED") {
		t.Fatalf("silence should be unresolved: %s", text)
	}
	if strings.Contains(text, "REFUTED") {
		t.Fatalf("silence was refuted: %s", text)
	}

	// A positive oracle refutation is the only path to REFUTED.
	result, _, err = server.CallTool(ctx, builtin.ToolConfirmFinding, map[string]interface{}{
		"title": "SQLi", "severity": "high", "target": "https://x.test/y",
		"evidence": "POST /y\nHTTP/1.1 200 OK", "reproduction_steps": "1. send it",
		"impact": "bypass", "recommendation": "parameterize", "oracle_verdict": "refuted",
	})
	if err != nil || result == nil {
		t.Fatalf("refuting call result=%#v err=%v", result, err)
	}
	if !result.IsError {
		t.Fatal("a refuted claim should be surfaced as an error result")
	}
	if !strings.Contains(toolResultText(result), "REFUTED") {
		t.Fatalf("oracle refutation did not refute: %s", toolResultText(result))
	}
}

func TestConfirmFindingToolRequiresSomeClaim(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "confirm-empty.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	server := mcp.NewServer(zap.NewNop())
	registerConfirmTools(server, db, zap.NewNop())

	result, _, err := server.CallTool(context.Background(), builtin.ToolConfirmFinding, map[string]interface{}{})
	if err != nil || result == nil || !result.IsError {
		t.Fatalf("an empty claim was accepted: result=%#v err=%v", result, err)
	}
}

func TestConfirmFindingToolRespectsProjectIsolation(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "confirm-scope.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	projA, _ := db.CreateProject(&database.Project{Name: "A"})
	projB, _ := db.CreateProject(&database.Project{Name: "B"})
	convA, _ := db.CreateConversation("a", database.ConversationCreateMeta{ProjectID: projA.ID})
	convB, err := db.CreateConversation("b", database.ConversationCreateMeta{ProjectID: projB.ID})
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := db.CreateVulnerability(&database.Vulnerability{
		ConversationID: convB.ID, ProjectID: projB.ID, Title: "Foreign", Severity: "high",
	})
	if err != nil {
		t.Fatal(err)
	}

	server := mcp.NewServer(zap.NewNop())
	registerConfirmTools(server, db, zap.NewNop())

	ctx := mcp.WithMCPConversationID(context.Background(), convA.ID)
	result, _, err := server.CallTool(ctx, builtin.ToolConfirmFinding, map[string]interface{}{"vulnerability_id": foreign.ID})
	if err != nil || result == nil || !result.IsError {
		t.Fatalf("a foreign-project finding was accessible: result=%#v err=%v", result, err)
	}
	if !strings.Contains(toolResultText(result), "access denied") {
		t.Fatalf("unexpected isolation error: %s", toolResultText(result))
	}
}
