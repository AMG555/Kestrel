package app

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kestrel/internal/artifact"
	"kestrel/internal/authctx"
	"kestrel/internal/database"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"

	"go.uber.org/zap"
)

func newEvidenceToolFixture(t *testing.T) (*database.DB, *mcp.Server, *database.Vulnerability) {
	t.Helper()
	db, err := database.NewDB(filepath.Join(t.TempDir(), "evidence-tools.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })

	proj, err := db.CreateProject(&database.Project{Name: "Evidence"})
	if err != nil {
		t.Fatal(err)
	}
	conv, err := db.CreateConversation("evidence", database.ConversationCreateMeta{ProjectID: proj.ID})
	if err != nil {
		t.Fatal(err)
	}
	vuln, err := db.CreateVulnerability(&database.Vulnerability{
		ConversationID: conv.ID,
		ProjectID:      proj.ID,
		Title:          "/api/login SQL injection",
		Severity:       "high",
		Status:         "open",
		Target:         "https://app.example.test/api/login",
	})
	if err != nil {
		t.Fatal(err)
	}

	server := mcp.NewServer(zap.NewNop())
	registerEvidenceTools(server, db, zap.NewNop())
	return db, server, vuln
}

func TestBindFindingEvidenceAgentReported(t *testing.T) {
	db, server, vuln := newEvidenceToolFixture(t)

	ctx := mcp.WithMCPConversationID(context.Background(), vuln.ConversationID)
	capture := "POST /api/login HTTP/1.1\r\nHost: app.example.test\r\n\r\nuser=admin' OR 1=1--"
	result, _, err := server.CallTool(ctx, builtin.ToolBindFindingEvidence, map[string]interface{}{
		"vulnerability_id": vuln.ID,
		"refs": []interface{}{
			map[string]interface{}{"kind": "http_request", "role": "proof", "note": "login payload", "content": capture},
			map[string]interface{}{"kind": "http_response", "role": "verification", "content": "HTTP/1.1 200 OK\r\n\r\n{\"role\":\"admin\"}"},
		},
	})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("bind result=%#v err=%v", result, err)
	}
	text := toolResultText(result)
	if !strings.Contains(text, "bound 2 evidence artifact(s)") {
		t.Fatalf("bind output = %s", text)
	}
	if !strings.Contains(text, artifact.Hash(capture)) {
		t.Fatalf("bind output did not name the content address:\n%s", text)
	}

	list, err := db.ListFindingEvidence(vuln.ID)
	if err != nil || len(list) != 2 {
		t.Fatalf("stored= %d err=%v, want 2", len(list), err)
	}
	if list[0].Kind != "http_request" || list[0].Role != "proof" || list[0].Origin != "agent_reported" {
		t.Fatalf("first artifact = %+v", list[0])
	}
	if list[0].ProjectID != vuln.ProjectID || list[0].ConversationID != vuln.ConversationID {
		t.Fatalf("artifact was not bound to the finding's project/conversation: %+v", list[0])
	}
}

func TestBindFindingEvidenceMachineObservedFromToolExecution(t *testing.T) {
	db, server, vuln := newEvidenceToolFixture(t)

	stdout := "uid=0(root) gid=0(root) groups=0(root)\n"
	exec := &mcp.ToolExecution{
		ID:        "exec-1",
		ToolName:  "shell",
		Status:    "completed",
		StartTime: time.Now().UTC(),
		Result:    &mcp.ToolResult{Content: []mcp.Content{{Type: "text", Text: stdout}}},
	}
	if err := db.SaveToolExecution(exec); err != nil {
		t.Fatalf("SaveToolExecution: %v", err)
	}

	ctx := mcp.WithMCPConversationID(context.Background(), vuln.ConversationID)
	result, _, err := server.CallTool(ctx, builtin.ToolBindFindingEvidence, map[string]interface{}{
		"vulnerability_id": vuln.ID,
		"refs":             []interface{}{map[string]interface{}{"tool_execution_id": "exec-1", "role": "proof"}},
	})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("bind result=%#v err=%v", result, err)
	}

	list, err := db.ListFindingEvidence(vuln.ID)
	if err != nil || len(list) != 1 {
		t.Fatalf("stored=%d err=%v, want 1", len(list), err)
	}
	got := list[0]
	if got.Origin != "machine_observed" {
		t.Fatalf("origin = %q, want machine_observed for a recorded execution", got.Origin)
	}
	if got.Content != strings.TrimSpace(stdout) || !artifact.Verify(got.Content, got.SHA256) {
		t.Fatalf("machine-observed content = %q (verify=%v)", got.Content, artifact.Verify(got.Content, got.SHA256))
	}
	if got.SourceExecution != "exec-1" {
		t.Fatalf("source_execution_id = %q, want exec-1", got.SourceExecution)
	}
}

func TestBindFindingEvidenceRejectsBadRefs(t *testing.T) {
	db, server, vuln := newEvidenceToolFixture(t)
	_ = db
	ctx := mcp.WithMCPConversationID(context.Background(), vuln.ConversationID)

	cases := map[string]map[string]interface{}{
		"neither source":    {"kind": "output", "role": "proof"},
		"both sources":      {"kind": "output", "content": "x", "tool_execution_id": "exec-1"},
		"content no kind":   {"content": "x"},
		"unknown execution": {"tool_execution_id": "missing"},
	}
	for name, ref := range cases {
		result, _, err := server.CallTool(ctx, builtin.ToolBindFindingEvidence, map[string]interface{}{
			"vulnerability_id": vuln.ID,
			"refs":             []interface{}{ref},
		})
		if err != nil {
			t.Fatalf("%s: unexpected transport error: %v", name, err)
		}
		if result == nil || !result.IsError {
			t.Errorf("%s: bad ref was accepted: %#v", name, result)
		}
	}

	// A ref list is required.
	result, _, err := server.CallTool(ctx, builtin.ToolBindFindingEvidence, map[string]interface{}{"vulnerability_id": vuln.ID})
	if err != nil || result == nil || !result.IsError {
		t.Fatalf("a bind without refs was accepted: result=%#v err=%v", result, err)
	}
}

func TestGetFindingEvidenceReportsVerification(t *testing.T) {
	db, server, vuln := newEvidenceToolFixture(t)

	if _, err := db.AddFindingEvidence(&database.FindingEvidence{
		VulnerabilityID: vuln.ID,
		ProjectID:       vuln.ProjectID,
		Kind:            "output",
		Role:            "proof",
		Content:         "proof-bytes",
	}); err != nil {
		t.Fatal(err)
	}

	// A read without content returns the manifest only.
	result, _, err := server.CallTool(context.Background(), builtin.ToolGetFindingEvidence, map[string]interface{}{"vulnerability_id": vuln.ID})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("get result=%#v err=%v", result, err)
	}
	text := toolResultText(result)
	if !strings.Contains(text, "1 of 1 verified") {
		t.Fatalf("get did not report verification: %s", text)
	}
	if strings.Contains(text, "proof-bytes") {
		t.Fatalf("manifest read embedded content: %s", text)
	}

	// include_content embeds the bytes.
	withContent, _, err := server.CallTool(context.Background(), builtin.ToolGetFindingEvidence, map[string]interface{}{
		"vulnerability_id": vuln.ID,
		"include_content":  true,
	})
	if err != nil || withContent == nil || withContent.IsError {
		t.Fatalf("get(include_content) result=%#v err=%v", withContent, err)
	}
	if !strings.Contains(toolResultText(withContent), "proof-bytes") {
		t.Fatalf("include_content did not embed the capture: %s", toolResultText(withContent))
	}

	// An unknown finding still answers, with a clear message.
	empty, _, err := server.CallTool(context.Background(), builtin.ToolGetFindingEvidence, map[string]interface{}{"vulnerability_id": "nope"})
	if err != nil || empty == nil || empty.IsError {
		t.Fatalf("unknown finding: result=%#v err=%v", empty, err)
	}
	if !strings.Contains(toolResultText(empty), "no bound evidence") {
		t.Fatalf("unknown finding message = %s", toolResultText(empty))
	}
}

// TestEvidenceToolsHaveAuthorizationPolicies pins that both new tools carry an
// explicit policy (never the "no policy registered" fall-through) and deny a
// caller without the required permission.
func TestEvidenceToolsHaveAuthorizationPolicies(t *testing.T) {
	db, _, _ := newEvidenceToolFixture(t)
	authorize := mcpToolAuthorizer(db)

	tools := []string{builtin.ToolBindFindingEvidence, builtin.ToolGetFindingEvidence}
	none := authctx.WithPrincipal(context.Background(), authctx.NewPrincipal("u", "u", database.RBACScopeAll, map[string]bool{}))
	for _, name := range tools {
		err := authorize(none, name, nil)
		if err == nil {
			t.Errorf("%s was allowed without any permission", name)
		}
		if err != nil && strings.Contains(err.Error(), "no authorization policy registered") {
			t.Errorf("%s has no explicit authorization policy", name)
		}
	}
}
