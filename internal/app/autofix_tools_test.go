package app

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kestrel/internal/authctx"
	"kestrel/internal/autofix"
	"kestrel/internal/config"
	"kestrel/internal/database"
	"kestrel/internal/demoguard"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"
	"kestrel/internal/toolsandbox"

	"go.uber.org/zap"
)

type autofixToolOutput struct {
	ProposalID         string               `json:"proposal_id"`
	Status             string               `json:"status"`
	ProposalOnly       bool                 `json:"proposal_only"`
	Applied            bool                 `json:"applied"`
	AutoApplied        bool                 `json:"auto_applied"`
	Committed          bool                 `json:"committed"`
	Pushed             bool                 `json:"pushed"`
	Merged             bool                 `json:"merged"`
	SourceTreeMutated  bool                 `json:"source_tree_mutated"`
	NetworkByTool      bool                 `json:"network_request_made_by_tool"`
	TestsExecuted      bool                 `json:"tests_executed_in_disposable_copy"`
	Diff               string               `json:"diff"`
	Files              []autofix.FileChange `json:"files"`
	Stats              autofix.Stats        `json:"stats"`
	Verification       autofix.Verification `json:"verification"`
	VerificationStatus string               `json:"verification_status"`
	Notes              []string             `json:"notes"`
}

func newAutofixTestDB(t *testing.T) *database.DB {
	t.Helper()
	db, err := database.NewDB(filepath.Join(t.TempDir(), "autofix-tool.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func resetAutofixSandbox(t *testing.T) {
	t.Helper()
	prev := toolsandbox.Configured()
	if err := toolsandbox.Configure(toolsandbox.Policy{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = toolsandbox.Configure(prev) })
}

func TestAutofixToolDisabledAndInvalidConfig(t *testing.T) {
	resetAutofixSandbox(t)
	server := mcp.NewServer(zap.NewNop())
	registerAutofixTools(server, &config.Config{}, nil, zap.NewNop())
	if server.ToolExists(builtin.ToolProposeFix) {
		t.Fatal("disabled autofix registered propose_fix")
	}
	server2 := mcp.NewServer(zap.NewNop())
	registerAutofixTools(server2, nil, nil, zap.NewNop())
	if server2.ToolExists(builtin.ToolProposeFix) {
		t.Fatal("autofix tool registered with nil config")
	}

	root := t.TempDir()
	link := filepath.Join(t.TempDir(), "linkroot")
	if err := os.Symlink(root, link); err != nil {
		t.Fatal(err)
	}
	for _, badRoot := range []string{"", "   ", "/", filepath.Join(root, "missing"), link, filepath.Join(root, "file.txt")} {
		if badRoot == filepath.Join(root, "file.txt") {
			if err := os.WriteFile(badRoot, []byte("x"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		server := mcp.NewServer(zap.NewNop())
		cfg := &config.Config{}
		cfg.Autofix.Enabled = true
		cfg.Autofix.Root = badRoot
		registerAutofixTools(server, cfg, newAutofixTestDB(t), zap.NewNop())
		if server.ToolExists(builtin.ToolProposeFix) {
			t.Fatalf("autofix registered with invalid root %q", badRoot)
		}
	}
	// Invalid allowlist prevents registration.
	server = mcp.NewServer(zap.NewNop())
	cfg := &config.Config{}
	cfg.Autofix.Enabled = true
	cfg.Autofix.Root = root
	cfg.Autofix.TestCommands = []string{"bad\ncommand"}
	registerAutofixTools(server, cfg, newAutofixTestDB(t), zap.NewNop())
	if server.ToolExists(builtin.ToolProposeFix) {
		t.Fatal("autofix registered with invalid test_commands")
	}

	demoguard.SetGlobal(demoguard.New(demoguard.Config{Enabled: true}))
	defer demoguard.SetGlobal(nil)
	server = mcp.NewServer(zap.NewNop())
	cfg = &config.Config{}
	cfg.Autofix.Enabled = true
	cfg.Autofix.Root = root
	registerAutofixTools(server, cfg, newAutofixTestDB(t), zap.NewNop())
	if server.ToolExists(builtin.ToolProposeFix) {
		t.Fatal("autofix tool registered in demo mode")
	}
}

func TestAutofixToolCreatesPendingProposalWithoutMutatingSource(t *testing.T) {
	resetAutofixSandbox(t)
	demoguard.SetGlobal(nil)
	root := t.TempDir()
	writeSASTFile(t, filepath.Join(root, "app.txt"), "line1\nold\nline3\n")
	writeSASTFile(t, filepath.Join(root, "keep", "doc.txt"), "keep\n")
	writeSASTFile(t, filepath.Join(root, ".env"), "DB_PASSWORD=supersecret999\n")
	writeSASTFile(t, filepath.Join(root, ".git", "config"), "[core]\n")
	outside := t.TempDir()
	writeSASTFile(t, filepath.Join(outside, "secret.txt"), "outside\n")
	if err := os.Symlink(filepath.Join(outside, "secret.txt"), filepath.Join(root, "link.txt")); err != nil {
		t.Fatal(err)
	}
	db := newAutofixTestDB(t)
	cfg := &config.Config{}
	cfg.Autofix.Enabled = true
	cfg.Autofix.Root = root
	cfg.Autofix.TestCommands = []string{"grep -q password app.txt", "sh -c 'echo password=leakme123; echo $HOME'"}
	server := mcp.NewServer(zap.NewNop())
	server.SetToolAuthorizer(mcpToolAuthorizer(db))
	registerAutofixTools(server, cfg, db, zap.NewNop())
	if !server.ToolExists(builtin.ToolProposeFix) {
		t.Fatal("enabled autofix did not register propose_fix")
	}

	diff := "--- a/app.txt\n+++ b/app.txt\n@@ -1,3 +1,3 @@\n line1\n-old\n+password = \"supersecret123\"\n line3\n--- /dev/null\n+++ b/created/new.txt\n@@ -0,0 +1 @@\n+hello\n"
	ctx := authctx.WithPrincipal(context.Background(), authctx.NewPrincipal("u1", "alice", database.RBACScopeAll, map[string]bool{"agent:execute": true}))
	res, _, err := server.CallTool(ctx, builtin.ToolProposeFix, map[string]interface{}{
		"diff":    diff,
		"title":   "Redact and create",
		"summary": "token=summersecret123 should be masked",
	})
	if err != nil || res == nil || res.IsError {
		t.Fatalf("propose_fix failed: result=%#v err=%v", res, err)
	}
	text := toolResultText(res)
	if strings.Contains(text, "supersecret123") || strings.Contains(text, "leakme123") || strings.Contains(text, "summersecret123") {
		t.Fatalf("tool output leaked secret:\n%s", text)
	}
	if strings.Contains(text, root) || strings.Contains(text, outside) {
		t.Fatalf("tool output leaked host path:\n%s", text)
	}
	var out autofixToolOutput
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatal(err)
	}
	if out.ProposalID == "" || out.Status != database.FixProposalStatusPending {
		t.Fatalf("proposal metadata = %+v", out)
	}
	if !out.ProposalOnly || out.Applied || out.AutoApplied || out.Committed || out.Pushed || out.Merged || out.SourceTreeMutated || out.NetworkByTool {
		t.Fatalf("provenance flags wrong: %+v", out)
	}
	if !out.TestsExecuted || out.VerificationStatus != "passed" || out.Verification.CommandsRun != 2 {
		t.Fatalf("verification = %+v status=%s", out.Verification, out.VerificationStatus)
	}
	if len(out.Files) != 2 || out.Stats.FilesChanged != 2 || out.Stats.FilesCreated != 1 {
		t.Fatalf("files/stats = %+v %+v", out.Files, out.Stats)
	}
	if len(out.Notes) == 0 || out.Diff == "" {
		t.Fatalf("notes/diff missing: %+v", out)
	}

	// The source tree is unchanged and the new file never appeared there.
	orig, err := os.ReadFile(filepath.Join(root, "app.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(orig) != "line1\nold\nline3\n" {
		t.Fatalf("source tree mutated: %q", orig)
	}
	if _, err := os.Stat(filepath.Join(root, "created", "new.txt")); !os.IsNotExist(err) {
		t.Fatalf("created file leaked into source tree: %v", err)
	}

	persisted, err := db.GetFixProposal(ctx, out.ProposalID)
	if err != nil {
		t.Fatal(err)
	}
	if persisted.Status != database.FixProposalStatusPending || persisted.CreatedBy != "alice" || persisted.CreatedByUserID != "u1" {
		t.Fatalf("persisted metadata = %+v", persisted)
	}
	if persisted.VerificationStatus != "passed" || len(persisted.Verification.Tests) != 2 {
		t.Fatalf("persisted verification = %+v", persisted.Verification)
	}
	for _, test := range persisted.Verification.Tests {
		if strings.Contains(test.Output, "leakme123") || strings.Contains(test.Output, root) {
			t.Fatalf("persisted test output leaked: %q", test.Output)
		}
	}
	if persisted.Diff == "" || strings.Contains(persisted.Diff, "supersecret123") {
		t.Fatalf("persisted diff redaction failed: %q", persisted.Diff)
	}
	if strings.Contains(persisted.Summary, "summersecret123") {
		t.Fatalf("persisted summary not redacted: %q", persisted.Summary)
	}
}

func TestAutofixToolRejectsInvalidArgsAndHonestVerificationStatuses(t *testing.T) {
	resetAutofixSandbox(t)
	demoguard.SetGlobal(nil)
	root := t.TempDir()
	writeSASTFile(t, filepath.Join(root, "app.txt"), "old\n")
	db := newAutofixTestDB(t)
	cfg := &config.Config{}
	cfg.Autofix.Enabled = true
	cfg.Autofix.Root = root
	cfg.Autofix.TestCommands = []string{"true", "false"}
	server := mcp.NewServer(zap.NewNop())
	registerAutofixTools(server, cfg, db, zap.NewNop())
	goodDiff := "--- a/app.txt\n+++ b/app.txt\n@@ -1 +1 @@\n-old\n+new\n"

	badArgs := []map[string]interface{}{
		{},
		{"diff": 42},
		{"diff": ""},
		{"diff": goodDiff, "title": 12},
		{"diff": goodDiff, "title": "bad\x00title"},
		{"diff": goodDiff, "title": strings.Repeat("a", 201)},
		{"diff": goodDiff, "summary": strings.Repeat("a", 4001)},
		{"diff": goodDiff, "tests": "true"},
		{"diff": goodDiff, "tests": []interface{}{1}},
		{"diff": goodDiff, "tests": []interface{}{"rm -rf /"}},
		{"diff": "--- a/../escape\n+++ b/../escape\n@@ -1 +1 @@\n-a\n+b\n"},
		{"diff": strings.Repeat("x", autofix.DefaultMaxPatchBytes+1)},
	}
	for _, args := range badArgs {
		res, _, err := server.CallTool(context.Background(), builtin.ToolProposeFix, args)
		if err != nil || res == nil || !res.IsError {
			t.Errorf("invalid args accepted: %v result=%#v err=%v", args, res, err)
		}
	}

	// Only the passing allowlisted command selected: status passed.
	res, _, err := server.CallTool(context.Background(), builtin.ToolProposeFix, map[string]interface{}{"diff": goodDiff, "tests": []interface{}{"true"}})
	if err != nil || res == nil || res.IsError {
		t.Fatalf("subset test call failed: %v %#v", err, res)
	}
	var out autofixToolOutput
	if err := json.Unmarshal([]byte(toolResultText(res)), &out); err != nil {
		t.Fatal(err)
	}
	if out.VerificationStatus != "passed" || out.Verification.CommandsRun != 1 {
		t.Fatalf("subset verification = %+v", out.Verification)
	}
	// Running all includes false: status failed.
	res, _, err = server.CallTool(context.Background(), builtin.ToolProposeFix, map[string]interface{}{"diff": goodDiff})
	if err != nil || res == nil || res.IsError {
		t.Fatalf("all tests call failed: %v %#v", err, res)
	}
	out = autofixToolOutput{}
	if err := json.Unmarshal([]byte(toolResultText(res)), &out); err != nil {
		t.Fatal(err)
	}
	if out.VerificationStatus != "failed" || out.Verification.CommandsRun != 2 {
		t.Fatalf("failing verification = %+v", out.Verification)
	}

	// No configured tests: honestly not_configured and nothing ran.
	cfg.Autofix.TestCommands = nil
	server2 := mcp.NewServer(zap.NewNop())
	registerAutofixTools(server2, cfg, db, zap.NewNop())
	res, _, err = server2.CallTool(context.Background(), builtin.ToolProposeFix, map[string]interface{}{"diff": goodDiff})
	if err != nil || res == nil || res.IsError {
		t.Fatalf("no-tests call failed: %v %#v", err, res)
	}
	out = autofixToolOutput{}
	if err := json.Unmarshal([]byte(toolResultText(res)), &out); err != nil {
		t.Fatal(err)
	}
	if out.VerificationStatus != "not_configured" || out.TestsExecuted || out.Verification.Ran {
		t.Fatalf("not_configured verification = %+v", out.Verification)
	}

	// nil db reports failure instead of claiming persistence.
	server3 := mcp.NewServer(zap.NewNop())
	registerAutofixTools(server3, cfg, nil, zap.NewNop())
	res, _, err = server3.CallTool(context.Background(), builtin.ToolProposeFix, map[string]interface{}{"diff": goodDiff})
	if err != nil || res == nil || !res.IsError {
		t.Fatalf("nil db call = %#v err=%v", res, err)
	}
	if !strings.Contains(toolResultText(res), "not saved") && !strings.Contains(toolResultText(res), "unavailable") {
		t.Fatalf("nil db error unclear: %s", toolResultText(res))
	}
}

func TestAutofixToolAuthorizationRequiresAgentExecute(t *testing.T) {
	authorize := mcpToolAuthorizer(nil)
	denied := authctx.WithPrincipal(context.Background(), authctx.NewPrincipal("user", "user", database.RBACScopeAssigned, map[string]bool{"project:write": true}))
	if err := authorize(denied, builtin.ToolProposeFix, nil); err == nil {
		t.Fatal("propose_fix allowed without agent:execute")
	}
	allowed := authctx.WithPrincipal(context.Background(), authctx.NewPrincipal("user", "user", database.RBACScopeAssigned, map[string]bool{"agent:execute": true}))
	if err := authorize(allowed, builtin.ToolProposeFix, nil); err != nil {
		t.Fatalf("propose_fix denied with agent:execute: %v", err)
	}
}
