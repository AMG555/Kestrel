package app

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"kestrel/internal/authctx"
	"kestrel/internal/config"
	"kestrel/internal/database"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"
	"kestrel/internal/wpsurface"

	"go.uber.org/zap"
)

func TestWordPressSurfaceToolDisabledByDefault(t *testing.T) {
	if !builtin.IsBuiltinTool(builtin.ToolAnalyzeWordPressCapture) {
		t.Fatal("analyze_wordpress_capture missing from builtin tool inventory")
	}
	server := mcp.NewServer(zap.NewNop())
	registerWordPressSurfaceTools(server, &config.Config{}, zap.NewNop())
	if server.ToolExists(builtin.ToolAnalyzeWordPressCapture) {
		t.Fatal("disabled wordpress_surface registered analyze_wordpress_capture")
	}
	server2 := mcp.NewServer(zap.NewNop())
	registerWordPressSurfaceTools(server2, nil, zap.NewNop())
	if server2.ToolExists(builtin.ToolAnalyzeWordPressCapture) {
		t.Fatal("WordPress surface tool registered with nil config")
	}
}

func TestWordPressSurfaceToolReturnsBoundedPassiveInventory(t *testing.T) {
	server := mcp.NewServer(zap.NewNop())
	cfg := &config.Config{}
	cfg.WordPressSurface.Enabled = true
	registerWordPressSurfaceTools(server, cfg, zap.NewNop())
	if !server.ToolExists(builtin.ToolAnalyzeWordPressCapture) {
		t.Fatal("analyze_wordpress_capture not registered when enabled")
	}

	const secret = "query-secret-value"
	const bodySecret = "raw-body-content-should-not-leak"
	result, _, err := server.CallTool(context.Background(), builtin.ToolAnalyzeWordPressCapture, map[string]interface{}{
		"url":  "https://user:pass@shop.example.test/wp-content/plugins/contact-form-7/readme.txt?token=" + secret + "#frag",
		"html": `<meta name="generator" content="WordPress 6.6.1"><script src="/wp-content/themes/storefront/app.js"></script>` + bodySecret,
		"rest_responses": []interface{}{
			`{"namespaces":["wp/v2","demo-plugin/v1"],"routes":{"/wc/store/v1/cart":{}}}`,
		},
		"readmes": []interface{}{
			map[string]interface{}{"slug": "contact-form-7", "content": "=== Contact Forms ===\nStable tag: 5.9.1\n" + bodySecret},
		},
		"stylesheets": []interface{}{
			map[string]interface{}{"slug": "storefront", "content": "/*\nTheme Name: Storefront Child\nTemplate: storefront-parent\nVersion: 4.5.0\n*/\n" + bodySecret},
		},
	})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("analyze result=%#v err=%v text=%s", result, err, toolResultText(result))
	}
	var out struct {
		Provenance          string `json:"provenance"`
		MachineObserved     bool   `json:"machine_observed"`
		NetworkRequestMade  bool   `json:"network_request_made"`
		ContentExecuted     bool   `json:"content_executed"`
		VulnerabilityDBUsed bool   `json:"vulnerability_db_used"`
		WordPressObserved   bool   `json:"wordpress_observed"`
		AnalysisTruncated   bool   `json:"analysis_truncated"`
		Counts              struct {
			Plugins  int `json:"plugins"`
			Themes   int `json:"themes"`
			Versions int `json:"version_candidates"`
			REST     int `json:"rest_namespaces"`
			Signals  int `json:"signals"`
		} `json:"counts"`
		Plugins []wpsurface.Component `json:"plugins"`
		Themes  []wpsurface.Component `json:"themes"`
		Notes   []string              `json:"notes"`
	}
	if err := json.Unmarshal([]byte(toolResultText(result)), &out); err != nil {
		t.Fatal(err)
	}
	if out.Provenance != "caller_supplied_wordpress_surface_capture" || out.MachineObserved || out.NetworkRequestMade || out.ContentExecuted || out.VulnerabilityDBUsed {
		t.Fatalf("unexpected provenance flags: %+v", out)
	}
	if !out.WordPressObserved || out.AnalysisTruncated || len(out.Notes) == 0 {
		t.Fatalf("unexpected metadata: %+v", out)
	}
	if out.Counts.Plugins != 3 || out.Counts.Themes != 2 || out.Counts.REST != 3 {
		t.Fatalf("unexpected counts: %+v plugins=%+v themes=%+v", out.Counts, out.Plugins, out.Themes)
	}
	if out.Counts.Versions != 3 || out.Counts.Signals == 0 {
		t.Fatalf("unexpected version/signal counts: %+v", out.Counts)
	}
	text := toolResultText(result)
	for _, leaked := range []string{secret, bodySecret, "user:pass"} {
		if strings.Contains(text, leaked) {
			t.Fatalf("tool output leaked %q:\n%s", leaked, text)
		}
	}

	again, _, err := server.CallTool(context.Background(), builtin.ToolAnalyzeWordPressCapture, map[string]interface{}{
		"url":  "https://user:pass@shop.example.test/wp-content/plugins/contact-form-7/readme.txt?token=" + secret + "#frag",
		"html": `<meta name="generator" content="WordPress 6.6.1"><script src="/wp-content/themes/storefront/app.js"></script>` + bodySecret,
		"rest_responses": []interface{}{
			`{"namespaces":["wp/v2","demo-plugin/v1"],"routes":{"/wc/store/v1/cart":{}}}`,
		},
		"readmes": []interface{}{
			map[string]interface{}{"slug": "contact-form-7", "content": "=== Contact Forms ===\nStable tag: 5.9.1\n" + bodySecret},
		},
		"stylesheets": []interface{}{
			map[string]interface{}{"slug": "storefront", "content": "/*\nTheme Name: Storefront Child\nTemplate: storefront-parent\nVersion: 4.5.0\n*/\n" + bodySecret},
		},
	})
	if err != nil || again == nil || again.IsError {
		t.Fatalf("second analyze result=%#v err=%v", again, err)
	}
	if toolResultText(result) != toolResultText(again) {
		t.Fatalf("tool output not deterministic:\n%s\n---\n%s", toolResultText(result), toolResultText(again))
	}
}

func TestWordPressSurfaceToolRejectsInvalidInput(t *testing.T) {
	server := mcp.NewServer(zap.NewNop())
	cfg := &config.Config{}
	cfg.WordPressSurface.Enabled = true
	registerWordPressSurfaceTools(server, cfg, zap.NewNop())

	cases := []map[string]interface{}{
		{},
		{"url": 42},
		{"url": strings.Repeat("a", wpsurface.MaxURLBytes+1)},
		{"html": 42},
		{"html": strings.Repeat("a", wpsurface.MaxHTMLBytes+1)},
		{"rest_responses": "not-an-array"},
		{"rest_responses": []interface{}{42}},
		{"rest_responses": []interface{}{"   "}},
		{"rest_responses": []interface{}{strings.Repeat("a", wpsurface.MaxRESTBytes+1)}},
		{"rest_responses": make([]interface{}, wpsurface.MaxRESTResponses+1)},
		{"readmes": "not-an-array"},
		{"readmes": []interface{}{map[string]interface{}{"slug": "ok"}}},
		{"readmes": []interface{}{map[string]interface{}{"slug": "../bad", "content": "x"}}},
		{"readmes": []interface{}{map[string]interface{}{"slug": strings.Repeat("a", 65), "content": "x"}}},
		{"readmes": []interface{}{map[string]interface{}{"slug": "ok", "content": ""}}},
		{"readmes": []interface{}{map[string]interface{}{"slug": "ok", "content": "x", "extra": true}}},
		{"readmes": []interface{}{map[string]interface{}{"slug": "ok", "content": strings.Repeat("a", wpsurface.MaxReadmeBytes+1)}}},
		{"stylesheets": []interface{}{map[string]interface{}{"slug": "ok", "content": strings.Repeat("a", wpsurface.MaxStylesheetBytes+1)}}},
		{"readmes": []interface{}{"not-an-object"}},
	}
	for _, args := range cases {
		res, _, err := server.CallTool(context.Background(), builtin.ToolAnalyzeWordPressCapture, args)
		if err != nil || res == nil || !res.IsError {
			t.Fatalf("invalid args accepted: %#v result=%#v err=%v", args, res, err)
		}
	}
}

func TestWordPressSurfaceToolAuthorizationRequiresAgentExecute(t *testing.T) {
	authorize := mcpToolAuthorizer(nil)
	denied := authctx.WithPrincipal(context.Background(), authctx.NewPrincipal("user", "user", database.RBACScopeAssigned, map[string]bool{"project:read": true}))
	if err := authorize(denied, builtin.ToolAnalyzeWordPressCapture, nil); err == nil {
		t.Fatal("analyze_wordpress_capture allowed without agent:execute")
	}
	allowed := authctx.WithPrincipal(context.Background(), authctx.NewPrincipal("user", "user", database.RBACScopeAssigned, map[string]bool{"agent:execute": true}))
	if err := authorize(allowed, builtin.ToolAnalyzeWordPressCapture, nil); err != nil {
		t.Fatalf("analyze_wordpress_capture denied with agent:execute: %v", err)
	}
}
