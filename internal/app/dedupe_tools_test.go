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

func TestDedupeFindingsToolClustersNearDuplicates(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "dedupe-tool.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	proj, err := db.CreateProject(&database.Project{Name: "Dedupe"})
	if err != nil {
		t.Fatal(err)
	}
	conv, err := db.CreateConversation("dedupe", database.ConversationCreateMeta{ProjectID: proj.ID})
	if err != nil {
		t.Fatal(err)
	}
	first, err := db.CreateVulnerability(&database.Vulnerability{
		ConversationID: conv.ID, ProjectID: proj.ID,
		Title: "SQL injection in /api/login username parameter", Type: "sqli", CWE: "CWE-89",
		Target:   "https://app.example.test/api/login",
		Evidence: "POST /api/login\nuser=admin' OR 1=1--\nHTTP/1.1 200 OK\n{\"role\":\"admin\"}",
		Severity: "high", Status: "confirmed",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateVulnerability(&database.Vulnerability{
		ConversationID: conv.ID, ProjectID: proj.ID,
		Title: "Authentication bypass via SQL injection in the login username field", Type: "sql-injection", CWE: "CWE-89",
		Target:   "https://app.example.test/api/login",
		Evidence: "POST /api/login with user=admin' OR 1=1-- returns HTTP/1.1 200 OK and a role admin session",
		Severity: "critical", Status: "suspected",
	}); err != nil {
		t.Fatal(err)
	}

	server := mcp.NewServer(zap.NewNop())
	registerDedupeTools(server, db, zap.NewNop())

	ctx := mcp.WithMCPConversationID(context.Background(), conv.ID)
	result, _, err := server.CallTool(ctx, builtin.ToolDedupeFindings, map[string]interface{}{})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("dedupe call result=%#v err=%v", result, err)
	}
	text := toolResultText(result)
	if !strings.Contains(text, "1 duplicate cluster") {
		t.Fatalf("near-duplicates were not clustered: %s", text)
	}
	if !strings.Contains(text, "nothing was merged") && !strings.Contains(text, "Nothing was merged") {
		t.Fatalf("the result did not state that nothing was changed: %s", text)
	}

	// Read-only: the findings are untouched.
	after, err := db.GetVulnerability(first.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.Title != first.Title || after.Severity != first.Severity || after.Status != first.Status {
		t.Fatalf("dedupe mutated a finding: before=%+v after=%+v", first, after)
	}
}

func TestDedupeFindingsToolCandidatesAndNoProject(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "dedupe-candidates.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	proj, _ := db.CreateProject(&database.Project{Name: "Dedupe"})
	conv, _ := db.CreateConversation("dedupe", database.ConversationCreateMeta{ProjectID: proj.ID})

	// Two findings that share a target and weakness but describe it very
	// differently: a candidate pair, not a confident cluster.
	for _, v := range []*database.Vulnerability{
		{ConversationID: conv.ID, ProjectID: proj.ID, Title: "Weak password policy", CWE: "CWE-521", Target: "https://app.example.test/signup", Evidence: "The signup form accepts the password password1", Severity: "medium"},
		{ConversationID: conv.ID, ProjectID: proj.ID, Title: "Account creation permits trivially guessable credentials", CWE: "CWE-521", Target: "https://app.example.test/signup", Evidence: "No minimum length or complexity is enforced when creating an account", Severity: "medium"},
	} {
		if _, err := db.CreateVulnerability(v); err != nil {
			t.Fatal(err)
		}
	}

	server := mcp.NewServer(zap.NewNop())
	registerDedupeTools(server, db, zap.NewNop())
	ctx := mcp.WithMCPConversationID(context.Background(), conv.ID)

	result, _, err := server.CallTool(ctx, builtin.ToolDedupeFindings, map[string]interface{}{
		"threshold":          0.4,
		"include_candidates": true,
	})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("dedupe candidates result=%#v err=%v", result, err)
	}
	if text := toolResultText(result); !strings.Contains(text, "judge whether these describe the same issue") {
		t.Fatalf("candidates were not surfaced: %s", text)
	}

	// With no project and no conversation there is nothing to scope to.
	result, _, err = server.CallTool(context.Background(), builtin.ToolDedupeFindings, map[string]interface{}{})
	if err != nil || result == nil || !result.IsError {
		t.Fatalf("an unscoped dedupe was accepted: result=%#v err=%v", result, err)
	}
}
