package app

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kestrel/internal/database"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"

	"go.uber.org/zap"
)

func saveTargetObservation(t *testing.T, db *database.DB, convID, id, url, result string, at time.Time) {
	t.Helper()
	exec := &mcp.ToolExecution{
		ID:             id,
		ToolName:       "http-framework-test",
		Arguments:      map[string]interface{}{"url": url},
		Status:         mcp.ToolExecutionStatusCompleted,
		Result:         &mcp.ToolResult{Content: []mcp.Content{{Type: "text", Text: result}}},
		StartTime:      at,
		EndTime:        func() *time.Time { e := at.Add(time.Second); return &e }(),
		ConversationID: convID,
	}
	if err := db.SaveToolExecution(exec); err != nil {
		t.Fatal(err)
	}
}

func newTargetReceiptEnv(t *testing.T) (*mcp.Server, context.Context, *database.DB, string) {
	t.Helper()
	db, err := database.NewDB(filepath.Join(t.TempDir(), "receipt-target.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	conv, err := db.CreateConversation("receipt-target", database.ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	server := mcp.NewServer(zap.NewNop())
	registerRecordVulnerabilityTool(server, db, db, zap.NewNop())
	return server, mcp.WithMCPConversationID(context.Background(), conv.ID), db, conv.ID
}

func findReceiptForConversation(t *testing.T, db *database.DB, convID string) *database.FindingEvidence {
	t.Helper()
	vulns, err := db.ListVulnerabilities(20, 0, database.VulnerabilityListFilter{ConversationID: convID})
	if err != nil {
		t.Fatal(err)
	}
	if len(vulns) != 1 {
		t.Fatalf("vulnerabilities = %d, want 1", len(vulns))
	}
	refs, err := db.ListFindingEvidence(vulns[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(refs) != 1 {
		t.Fatalf("evidence artifacts = %d, want 1", len(refs))
	}
	return refs[0]
}

func TestRecordVulnerabilityBindsReceiptToTargetNotNewerUnrelatedExecution(t *testing.T) {
	server, ctx, db, conv := newTargetReceiptEnv(t)
	base := time.Now().UTC().Add(-2 * time.Minute)
	const loginBody = `{"authentication":{"token":"eyJhbGciOiJSUzI1NiJ9.eyJkYXRhIjp7ImVtYWlsIjoiYWRtaW5AZXhhbXBsZS50ZXN0In19.signature"}}`
	saveTargetObservation(t, db, conv, "exec-login", "http://127.0.0.1:3000/rest/user/login",
		"HTTP/1.1 200 OK\nContent-Type: application/json; charset=utf-8\n\n"+loginBody, base)
	// Saved later, same generic Content-Type, unrelated endpoint. This is the
	// most recent execution, so the old first-match receipt selection bound it.
	saveTargetObservation(t, db, conv, "exec-track-order", "http://127.0.0.1:3000/rest/track-order/test",
		"HTTP/1.1 200 OK\nContent-Type: application/json; charset=utf-8\n\n{\"status\":\"error\"}", base.Add(30*time.Second))

	result, _, err := server.CallTool(ctx, builtin.ToolRecordVulnerability, recordArgs(
		"http://127.0.0.1:3000/rest/user/login",
		"Content-Type: application/json; charset=utf-8\n\n"+loginBody,
	))
	if err != nil {
		t.Fatalf("call error: %v", err)
	}
	if result == nil || result.IsError {
		t.Fatalf("observed login evidence refused: %s", toolResultText(result))
	}
	ref := findReceiptForConversation(t, db, conv)
	if ref.SourceExecution != "exec-login" {
		t.Fatalf("receipt source execution = %q, want exec-login (must not bind newer unrelated response)", ref.SourceExecution)
	}
	if !strings.Contains(ref.Content, loginBody) {
		t.Fatalf("receipt did not capture the login response: %q", ref.Content)
	}
	if strings.Contains(ref.Content, `"status":"error"`) {
		t.Fatalf("receipt captured the unrelated track-order response: %q", ref.Content)
	}
}

func TestRecordVulnerabilityRefusesEvidenceFromUnrelatedPath(t *testing.T) {
	server, ctx, db, conv := newTargetReceiptEnv(t)
	saveTargetObservation(t, db, conv, "exec-track-order", "http://127.0.0.1:3000/rest/track-order/test",
		"HTTP/1.1 200 OK\nContent-Type: application/json; charset=utf-8\n\n{\"status\":\"error\"}", time.Now().UTC())

	result, _, err := server.CallTool(ctx, builtin.ToolRecordVulnerability, recordArgs(
		"http://127.0.0.1:3000/rest/user/login",
		"HTTP/1.1 200 OK\nContent-Type: application/json; charset=utf-8",
	))
	if err != nil {
		t.Fatalf("call error: %v", err)
	}
	if result == nil || !result.IsError {
		t.Fatal("evidence from an unrelated target path was accepted")
	}
	text := toolResultText(result)
	if !strings.Contains(text, "/rest/user/login") || !strings.Contains(text, "provenance") {
		t.Fatalf("rejection does not name the missing path: %s", text)
	}
	if got := countRecorded(t, db); got != 0 {
		t.Fatalf("recorded %d findings from unrelated-path evidence, want 0", got)
	}
}

func TestRecordVulnerabilitySelectsDistinctiveSameTargetReceipt(t *testing.T) {
	server, ctx, db, conv := newTargetReceiptEnv(t)
	base := time.Now().UTC().Add(-2 * time.Minute)
	saveTargetObservation(t, db, conv, "exec-exploit", "http://127.0.0.1:3000/rest/user/login",
		"HTTP/1.1 200 OK\nContent-Type: application/json; charset=utf-8\n\n{\"authentication\":{\"bid\":1,\"umail\":\"admin@example.test\"}}", base)
	saveTargetObservation(t, db, conv, "exec-baseline", "http://127.0.0.1:3000/rest/user/login",
		"HTTP/1.1 401 Unauthorized\nContent-Type: application/json; charset=utf-8\n\n{\"error\":\"Invalid email or password.\"}", base.Add(30*time.Second))

	result, _, err := server.CallTool(ctx, builtin.ToolRecordVulnerability, recordArgs(
		"http://127.0.0.1:3000/rest/user/login",
		"HTTP/1.1 200 OK\nContent-Type: application/json; charset=utf-8\n\n{\"authentication\":{\"bid\":1,\"umail\":\"admin@example.test\"}}",
	))
	if err != nil {
		t.Fatalf("call error: %v", err)
	}
	if result == nil || result.IsError {
		t.Fatalf("observed login evidence refused: %s", toolResultText(result))
	}
	ref := findReceiptForConversation(t, db, conv)
	if ref.SourceExecution != "exec-exploit" {
		t.Fatalf("receipt source execution = %q, want exec-exploit (body line must beat generic header line)", ref.SourceExecution)
	}
}

func TestExtractTargetPathAndPathMatching(t *testing.T) {
	cases := map[string]string{
		"https://target.test/rest/user/login":     "/rest/user/login",
		"GET https://target.test/rest/user/login": "/rest/user/login",
		"GET /api/Feedbacks":                      "/api/Feedbacks",
		"/api/BasketItems/{id}":                   "/api/BasketItems/{id}",
		"GET /catalog - searchTerm parameter":     "/catalog",
		"https://target.test/":                    "/",
		"target.test:8080/path":                   "",
		"POST /rest/user/login - q":               "/rest/user/login",
	}
	for in, want := range cases {
		if got := extractTargetPath(in); got != want {
			t.Errorf("extractTargetPath(%q) = %q, want %q", in, got, want)
		}
	}
	if got := pathMatchesTarget("/api/BasketItems/7", "/api/BasketItems/{id}"); got != matchPath {
		t.Errorf("placeholder path match = %d, want matchPath", got)
	}
	if got := pathMatchesTarget("/rest/captcha", "/rest/admin/application-configuration"); got != matchNone {
		t.Errorf("unrelated path match = %d, want matchNone", got)
	}
	if got := pathMatchesTarget("/rest/user/login", "/rest/user/login"); got != matchExact {
		t.Errorf("exact path match = %d, want matchExact", got)
	}
	if got := pathMatchesTarget("/console/css/x", "/console/"); got != matchPath {
		t.Errorf("subroute path match = %d, want matchPath", got)
	}
}
