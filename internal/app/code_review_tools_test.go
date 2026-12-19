package app

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"kestrel/internal/authctx"
	"kestrel/internal/codereview"
	"kestrel/internal/config"
	"kestrel/internal/database"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"

	"go.uber.org/zap"
)

func TestCodeReviewToolDisabledByDefault(t *testing.T) {
	server := mcp.NewServer(zap.NewNop())
	registerCodeReviewTools(server, &config.Config{}, zap.NewNop())
	if server.ToolExists(builtin.ToolReviewCodeDiff) {
		t.Fatal("disabled code_review registered review_code_diff")
	}
	server2 := mcp.NewServer(zap.NewNop())
	registerCodeReviewTools(server2, nil, zap.NewNop())
	if server2.ToolExists(builtin.ToolReviewCodeDiff) {
		t.Fatal("code review tool registered with nil config")
	}
}

func TestCodeReviewToolReturnsRedactedLeads(t *testing.T) {
	server := mcp.NewServer(zap.NewNop())
	cfg := &config.Config{}
	cfg.CodeReview.Enabled = true
	registerCodeReviewTools(server, cfg, zap.NewNop())
	if !server.ToolExists(builtin.ToolReviewCodeDiff) {
		t.Fatal("review_code_diff not registered when enabled")
	}

	secret := "s3cr3t-value-987654"
	diff := "diff --git a/app.js b/app.js\n" +
		"--- a/app.js\n+++ b/app.js\n" +
		"@@ -1,2 +1,4 @@\n" +
		"-const old = eval(input);\n" +
		" const x = 1;\n" +
		"+el.innerHTML = userInput;\n" +
		"+const api = \"https://api.example.test/?token=" + secret + "\";\n" +
		"+fetch(\"https://api.example.test/items?token=query-secret-123\" + path);\n"
	result, _, err := server.CallTool(context.Background(), builtin.ToolReviewCodeDiff, map[string]interface{}{
		"diff": diff,
	})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("review result=%#v err=%v text=%s", result, err, toolResultText(result))
	}
	var out struct {
		Provenance         string `json:"provenance"`
		MachineObserved    bool   `json:"machine_observed"`
		NetworkRequestMade bool   `json:"network_request_made"`
		RepositoryAccessed bool   `json:"repository_accessed"`
		CodeExecuted       bool   `json:"code_executed"`
		DiffScannedBytes   int    `json:"diff_scanned_bytes"`
		HunksParsed        int    `json:"hunks_parsed"`
		Counts             struct {
			Files        int            `json:"files"`
			AddedLines   int            `json:"added_lines"`
			RemovedLines int            `json:"removed_lines"`
			Leads        int            `json:"leads"`
			ByCategory   map[string]int `json:"by_category"`
			ByConfidence map[string]int `json:"by_confidence"`
		} `json:"counts"`
		Files       []codereview.FileSummary `json:"files"`
		Leads       []codereview.Finding     `json:"leads"`
		RuleCatalog []codereview.RuleInfo    `json:"rule_catalog"`
		Notes       []string                 `json:"notes"`
	}
	if err := json.Unmarshal([]byte(toolResultText(result)), &out); err != nil {
		t.Fatal(err)
	}
	if out.Provenance != "caller_supplied_unified_diff" || out.MachineObserved || out.NetworkRequestMade || out.RepositoryAccessed || out.CodeExecuted {
		t.Fatalf("unexpected provenance flags: %+v", out)
	}
	if out.DiffScannedBytes != len(diff) || out.HunksParsed != 1 || out.Counts.AddedLines != 3 || out.Counts.RemovedLines != 1 {
		t.Fatalf("unexpected parse counts: %+v", out)
	}
	if out.Counts.Files != 1 || out.Counts.Leads != len(out.Leads) || out.Counts.Leads < 2 || len(out.Notes) == 0 {
		t.Fatalf("unexpected counts/notes: %+v", out)
	}
	if out.Counts.ByCategory[codereview.CategoryXSS] == 0 || out.Counts.ByConfidence[codereview.ConfidenceMedium] == 0 {
		t.Fatalf("category/confidence counts missing: %+v", out.Counts)
	}
	if len(out.RuleCatalog) == 0 || out.RuleCatalog[0].Recommendation == "" {
		t.Fatalf("rule catalog missing: %+v", out.RuleCatalog)
	}
	leadRules := map[string]codereview.Finding{}
	for _, lead := range out.Leads {
		leadRules[lead.RuleID] = lead
	}
	if _, ok := leadRules["dom_xss_sink"]; !ok {
		t.Fatalf("dom_xss_sink lead missing: %+v", out.Leads)
	}
	if _, ok := leadRules["eval"]; ok {
		t.Fatalf("removed line must not be reviewed: %+v", out.Leads)
	}
	text := toolResultText(result)
	if strings.Contains(text, secret) || strings.Contains(text, "query-secret-123") {
		t.Fatalf("tool output leaked secret or query value:\n%s", text)
	}
	if strings.Contains(text, "eval(input)") {
		t.Fatalf("removed code appeared in output:\n%s", text)
	}
}

func TestCodeReviewToolRejectsInvalidInput(t *testing.T) {
	server := mcp.NewServer(zap.NewNop())
	cfg := &config.Config{}
	cfg.CodeReview.Enabled = true
	registerCodeReviewTools(server, cfg, zap.NewNop())

	cases := []map[string]interface{}{
		{},
		{"diff": 42},
		{"diff": "   "},
		{"diff": strings.Repeat("a", codereview.MaxDiffBytes+1)},
		{"diff": "not a diff\njust prose\n"},
	}
	for _, args := range cases {
		res, _, err := server.CallTool(context.Background(), builtin.ToolReviewCodeDiff, args)
		if err != nil || res == nil || !res.IsError {
			t.Fatalf("invalid args accepted: %v result=%#v err=%v", args, res, err)
		}
	}
}

func TestCodeReviewToolAuthorizationRequiresAgentExecute(t *testing.T) {
	authorize := mcpToolAuthorizer(nil)
	denied := authctx.WithPrincipal(context.Background(), authctx.NewPrincipal("user", "user", database.RBACScopeAssigned, map[string]bool{"project:write": true}))
	if err := authorize(denied, builtin.ToolReviewCodeDiff, nil); err == nil {
		t.Fatal("review_code_diff allowed without agent:execute")
	}
	allowed := authctx.WithPrincipal(context.Background(), authctx.NewPrincipal("user", "user", database.RBACScopeAssigned, map[string]bool{"agent:execute": true}))
	if err := authorize(allowed, builtin.ToolReviewCodeDiff, nil); err != nil {
		t.Fatalf("review_code_diff denied with agent:execute: %v", err)
	}
}
