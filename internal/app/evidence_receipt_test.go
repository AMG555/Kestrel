package app

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kestrel/internal/artifact"
	"kestrel/internal/database"
	"kestrel/internal/findingstore"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"
	"kestrel/internal/report"

	"go.uber.org/zap"
)

// receiptOutput is a plausible tool response: the finding quotes one line of
// it, and the whole body is what a reader needs to see to judge the claim.
const receiptOutput = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<div id=\"searchTerm\">reflected payload</div>"

func newReceiptFixture(t *testing.T) (*database.DB, *database.Project, *database.Conversation, *mcp.Server) {
	t.Helper()
	db, err := database.NewDB(filepath.Join(t.TempDir(), "receipt.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })

	proj, err := db.CreateProject(&database.Project{Name: "Receipt"})
	if err != nil {
		t.Fatal(err)
	}
	conv, err := db.CreateConversation("receipt", database.ConversationCreateMeta{ProjectID: proj.ID})
	if err != nil {
		t.Fatal(err)
	}

	exec := &mcp.ToolExecution{
		ID:             "exec-receipt-1",
		ToolName:       "http_request",
		Status:         "completed",
		Arguments:      map[string]interface{}{"url": "https://app.example.test/catalog?searchTerm=x"},
		Result:         &mcp.ToolResult{Content: []mcp.Content{{Type: "text", Text: receiptOutput}}},
		StartTime:      time.Now().Add(-time.Minute),
		ConversationID: conv.ID,
	}
	if err := db.SaveToolExecution(exec); err != nil {
		t.Fatal(err)
	}

	server := mcp.NewServer(zap.NewNop())
	registerVulnerabilityTools(server, db, findingstore.Open(nil, db), zap.NewNop())
	return db, proj, conv, server
}

func recordReceiptFinding(t *testing.T, server *mcp.Server, conv *database.Conversation) *mcp.ToolResult {
	t.Helper()
	ctx := mcp.WithMCPConversationID(context.Background(), conv.ID)
	result, _, err := server.CallTool(ctx, builtin.ToolRecordVulnerability, map[string]interface{}{
		"title":              "Reflected XSS in searchTerm",
		"description":        "The search term is reflected without encoding.",
		"severity":           "high",
		"vulnerability_type": "xss",
		"target":             "https://app.example.test/catalog",
		"reproduction_steps": "1. Request /catalog?searchTerm=<payload>\n2. Observe the payload in the response body.",
		"evidence":           receiptOutput,
		"impact":             "An attacker can run script in a victim's session.",
		"recommendation":     "Encode the parameter on output.",
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.IsError {
		t.Fatalf("record_vulnerability refused the finding: %s", result.Content[0].Text)
	}
	return result
}

func TestRecordVulnerabilityBindsProvenanceReceipt(t *testing.T) {
	db, proj, conv, server := newReceiptFixture(t)
	recordReceiptFinding(t, server, conv)

	vulns, err := db.ListVulnerabilities(10, 0, database.VulnerabilityListFilter{ConversationID: conv.ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(vulns) != 1 {
		t.Fatalf("vulnerabilities = %d, want 1", len(vulns))
	}
	vuln := vulns[0]

	refs, err := db.ListFindingEvidence(vuln.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(refs) != 1 {
		t.Fatalf("evidence artifacts = %d, want 1: the gate matched an execution but the finding kept no receipt", len(refs))
	}
	ref := refs[0]
	if ref.Origin != string(artifact.OriginMachineObserved) {
		t.Errorf("origin = %q, want machine_observed", ref.Origin)
	}
	if ref.SourceExecution != "exec-receipt-1" {
		t.Errorf("source execution = %q, want exec-receipt-1", ref.SourceExecution)
	}
	if ref.Kind != string(artifact.KindOutput) || ref.Role != string(artifact.RoleProof) {
		t.Errorf("kind/role = %s/%s, want output/proof", ref.Kind, ref.Role)
	}
	if ref.Content != receiptOutput {
		t.Errorf("receipt content = %q, want the full tool output", ref.Content)
	}
	if ref.SHA256 != artifact.Hash(receiptOutput) {
		t.Errorf("receipt hash does not cover the stored bytes")
	}

	// The report must promote the finding from a claim to a capture and name
	// the execution the bytes came from.
	doc := report.BuildDocument(report.BuildInput{
		Project:  proj,
		Vulns:    vulns,
		Evidence: map[string][]*database.FindingEvidence{vuln.ID: refs},
	})
	md := report.RenderMarkdownDocument(doc)
	if !strings.Contains(md, "CAPTURED") {
		t.Errorf("report did not mark the receipt-backed finding CAPTURED:\n%s", md)
	}
	if !strings.Contains(md, "source execution: `exec-receipt-1`") {
		t.Errorf("report did not name the source execution:\n%s", md)
	}
}

func TestRecordVulnerabilityDoesNotDuplicateReceipt(t *testing.T) {
	db, _, conv, server := newReceiptFixture(t)
	recordReceiptFinding(t, server, conv)
	// Re-observing the same finding from the same execution merges the record;
	// it must not append a second copy of the same capture.
	recordReceiptFinding(t, server, conv)

	vulns, err := db.ListVulnerabilities(10, 0, database.VulnerabilityListFilter{ConversationID: conv.ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(vulns) != 1 {
		t.Fatalf("vulnerabilities = %d, want 1 after merge", len(vulns))
	}
	refs, err := db.ListFindingEvidence(vulns[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(refs) != 1 {
		t.Fatalf("evidence artifacts = %d after re-observation, want 1", len(refs))
	}
}
