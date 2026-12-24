package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"kestrel/internal/authctx"
	"kestrel/internal/config"
	"kestrel/internal/database"
	"kestrel/internal/jsanalyze"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"

	"go.uber.org/zap"
)

func TestJSAnalysisToolDisabledByDefault(t *testing.T) {
	server := mcp.NewServer(zap.NewNop())
	registerJSAnalysisTools(server, &config.Config{}, zap.NewNop())
	if server.ToolExists(builtin.ToolAnalyzeJavaScriptCapture) {
		t.Fatal("disabled js_analysis registered analyze_javascript_capture")
	}
	server2 := mcp.NewServer(zap.NewNop())
	registerJSAnalysisTools(server2, nil, zap.NewNop())
	if server2.ToolExists(builtin.ToolAnalyzeJavaScriptCapture) {
		t.Fatal("javascript analysis tool registered with nil config")
	}
}

func TestJSAnalysisToolReturnsRedactedLeads(t *testing.T) {
	server := mcp.NewServer(zap.NewNop())
	cfg := &config.Config{}
	cfg.JSAnalysis.Enabled = true
	registerJSAnalysisTools(server, cfg, zap.NewNop())
	if !server.ToolExists(builtin.ToolAnalyzeJavaScriptCapture) {
		t.Fatal("analyze_javascript_capture not registered when enabled")
	}

	secret := "s3cr3t-value-987654"
	script := strings.Join([]string{
		`const api = "https://user:pass@api.example.test/v1/items?token=query-secret&page=2#frag";`,
		`fetch("/api/inline");`,
		`const cfg = { password: "` + secret + `" };`,
		`//# sourceMappingURL=app.js.map`,
		"out.innerHTML = \"<b>\" + location.hash;",
	}, "\n")
	result, _, err := server.CallTool(context.Background(), builtin.ToolAnalyzeJavaScriptCapture, map[string]interface{}{
		"script": script,
	})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("analyze result=%#v err=%v text=%s", result, err, toolResultText(result))
	}
	var out struct {
		Provenance         string `json:"provenance"`
		MachineObserved    bool   `json:"machine_observed"`
		NetworkRequestMade bool   `json:"network_request_made"`
		ScriptExecuted     bool   `json:"script_executed"`
		ScriptScannedBytes int    `json:"script_scanned_bytes"`
		Counts             struct {
			Endpoints        int `json:"endpoints"`
			QueryParameters  int `json:"query_parameters"`
			SourceMaps       int `json:"source_maps"`
			SecretCandidates int `json:"secret_candidates"`
			DOMXSSLeads      int `json:"dom_xss_leads"`
		} `json:"counts"`
		DOMXSSLeads []struct {
			Source     string `json:"source"`
			Sink       string `json:"sink"`
			Confidence string `json:"confidence"`
		} `json:"dom_xss_leads"`
		Notes []string `json:"notes"`
	}
	if err := json.Unmarshal([]byte(toolResultText(result)), &out); err != nil {
		t.Fatal(err)
	}
	if out.Provenance != "caller_supplied_script_capture" || out.MachineObserved || out.NetworkRequestMade || out.ScriptExecuted {
		t.Fatalf("unexpected provenance flags: %+v", out)
	}
	if out.Counts.Endpoints != 2 || out.Counts.QueryParameters != 2 || out.Counts.SourceMaps != 1 || out.Counts.SecretCandidates != 1 || out.Counts.DOMXSSLeads != 1 {
		t.Fatalf("unexpected counts: %+v payload=%s", out.Counts, toolResultText(result))
	}
	if len(out.DOMXSSLeads) != 1 || out.DOMXSSLeads[0].Source != "location.hash" || out.DOMXSSLeads[0].Sink != "innerHTML" || out.DOMXSSLeads[0].Confidence != "high" {
		t.Fatalf("unexpected dom xss leads: %+v", out.DOMXSSLeads)
	}
	if out.ScriptScannedBytes != len(script) || len(out.Notes) == 0 {
		t.Fatalf("unexpected metadata: %+v", out)
	}
	text := toolResultText(result)
	for _, leaked := range []string{secret, "query-secret", "user:pass", "<b>"} {
		if strings.Contains(text, leaked) {
			t.Fatalf("tool output leaked %q:\n%s", leaked, text)
		}
	}
	for _, want := range []string{"https://api.example.test/v1/items", "/api/inline", "app.js.map", "generic_secret_assignment", "location.hash", "innerHTML"} {
		if !strings.Contains(text, want) {
			t.Fatalf("tool output missing %q:\n%s", want, text)
		}
	}
}

func TestJSAnalysisToolRejectsInvalidInput(t *testing.T) {
	server := mcp.NewServer(zap.NewNop())
	cfg := &config.Config{}
	cfg.JSAnalysis.Enabled = true
	registerJSAnalysisTools(server, cfg, zap.NewNop())

	cases := []map[string]interface{}{
		{},
		{"script": 42},
		{"script": "   "},
		{"script": strings.Repeat("a", jsanalyze.MaxScriptBytes+1)},
	}
	for _, args := range cases {
		res, _, err := server.CallTool(context.Background(), builtin.ToolAnalyzeJavaScriptCapture, args)
		if err != nil || res == nil || !res.IsError {
			t.Fatalf("invalid args accepted: result=%#v err=%v", res, err)
		}
	}
}

func TestJSAnalysisToolAuthorizationRequiresAgentExecute(t *testing.T) {
	authorize := mcpToolAuthorizer(nil)
	denied := authctx.WithPrincipal(context.Background(), authctx.NewPrincipal("user", "user", database.RBACScopeAssigned, map[string]bool{"project:read": true}))
	if err := authorize(denied, builtin.ToolAnalyzeJavaScriptCapture, nil); err == nil {
		t.Fatal("analyze_javascript_capture allowed without agent:execute")
	}
	allowed := authctx.WithPrincipal(context.Background(), authctx.NewPrincipal("user", "user", database.RBACScopeAssigned, map[string]bool{"agent:execute": true}))
	if err := authorize(allowed, builtin.ToolAnalyzeJavaScriptCapture, nil); err != nil {
		t.Fatalf("analyze_javascript_capture denied with agent:execute: %v", err)
	}
}

func TestDiscoveryCrawlJavaScriptAnalysisIntegration(t *testing.T) {
	secretValue := "s3cr3t-value-987654"
	fixture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(`<html><head><title>Scripts</title></head><body><script src="/app.js"></script><script>fetch("/api/inline"); el.innerHTML = location.hash;</script></body></html>`))
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = w.Write([]byte("fetch(\"/api/items?token=hidden\");\nconst cfg = { password: \"" + secretValue + "\" };\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(fixture.Close)
	scope := fmt.Sprintf(`{"targets":[%q],"exclude":[]}`, fixture.URL)
	server, ctx, _, _, _ := newDiscoveryEnv(t, true, scope, func(cfg *config.Config) {
		cfg.JSAnalysis.Enabled = true
	})
	result, _, err := server.CallTool(ctx, builtin.ToolCrawlSurface, map[string]interface{}{
		"seeds": []interface{}{fixture.URL + "/"},
	})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("crawl result=%#v err=%v text=%s", result, err, toolResultText(result))
	}
	var crawlOut struct {
		JavaScriptAnalysis jsanalyze.Summary `json:"javascript_analysis"`
		JavaScriptNote     string            `json:"javascript_note"`
		Limits             struct {
			JavaScriptAnalysis bool `json:"javascript_analysis"`
		} `json:"limits"`
	}
	if err := json.Unmarshal([]byte(toolResultText(result)), &crawlOut); err != nil {
		t.Fatalf("decode crawl output: %v\n%s", err, toolResultText(result))
	}
	if !crawlOut.Limits.JavaScriptAnalysis || crawlOut.JavaScriptNote == "" {
		t.Fatalf("javascript analysis metadata missing: %+v", crawlOut)
	}
	if crawlOut.JavaScriptAnalysis.BlocksAnalyzed != 2 || crawlOut.JavaScriptAnalysis.EndpointCount != 2 || crawlOut.JavaScriptAnalysis.SecretCandidateCount != 1 || crawlOut.JavaScriptAnalysis.DOMXSSLeadCount != 1 {
		t.Fatalf("unexpected javascript analysis summary: %+v", crawlOut.JavaScriptAnalysis)
	}
	text := toolResultText(result)
	if strings.Contains(text, secretValue) {
		t.Fatalf("crawl output leaked script secret value:\n%s", text)
	}

	listResult, _, err := server.CallTool(ctx, builtin.ToolListSurfaceNodes, map[string]interface{}{"kind": "script"})
	if err != nil || listResult == nil || listResult.IsError {
		t.Fatalf("list result=%#v err=%v text=%s", listResult, err, toolResultText(listResult))
	}
	listText := toolResultText(listResult)
	if !strings.Contains(listText, `"javascript_analysis"`) || strings.Contains(listText, secretValue) {
		t.Fatalf("listed node javascript analysis missing or leaked secret:\n%s", listText)
	}
}
