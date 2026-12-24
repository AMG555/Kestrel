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
	"kestrel/internal/headeranalysis"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"

	"go.uber.org/zap"
)

func TestHeaderAnalysisToolDisabledByDefault(t *testing.T) {
	if !builtin.IsBuiltinTool(builtin.ToolAnalyzeHTTPHeaders) {
		t.Fatal("analyze_http_headers missing from builtin tool inventory")
	}
	server := mcp.NewServer(zap.NewNop())
	registerHeaderAnalysisTools(server, &config.Config{}, zap.NewNop())
	if server.ToolExists(builtin.ToolAnalyzeHTTPHeaders) {
		t.Fatal("disabled header_analysis registered analyze_http_headers")
	}
	server2 := mcp.NewServer(zap.NewNop())
	registerHeaderAnalysisTools(server2, nil, zap.NewNop())
	if server2.ToolExists(builtin.ToolAnalyzeHTTPHeaders) {
		t.Fatal("header analysis tool registered with nil config")
	}
}

func TestHeaderAnalysisToolReturnsBoundedLeadsWithoutCookieValues(t *testing.T) {
	server := mcp.NewServer(zap.NewNop())
	cfg := &config.Config{}
	cfg.HeaderAnalysis.Enabled = true
	registerHeaderAnalysisTools(server, cfg, zap.NewNop())
	if !server.ToolExists(builtin.ToolAnalyzeHTTPHeaders) {
		t.Fatal("analyze_http_headers not registered when enabled")
	}

	const cookieSecret = "super-secret-session-value"
	result, _, err := server.CallTool(context.Background(), builtin.ToolAnalyzeHTTPHeaders, map[string]interface{}{
		"url": "https://app.example.test/login?token=query-secret#frag",
		"headers": map[string]interface{}{
			"Content-Type":              "text/html; charset=utf-8",
			"Content-Security-Policy":   "default-src 'self'; script-src 'self' 'unsafe-inline'",
			"Strict-Transport-Security": "max-age=31536000",
			"X-Content-Type-Options":    "nosniff",
			"X-Frame-Options":           "DENY",
			"Referrer-Policy":           "no-referrer",
			"Set-Cookie":                []interface{}{"sid=" + cookieSecret + "; Path=/; Secure"},
		},
	})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("analyze result=%#v err=%v text=%s", result, err, toolResultText(result))
	}
	var out struct {
		Provenance         string `json:"provenance"`
		MachineObserved    bool   `json:"machine_observed"`
		NetworkRequestMade bool   `json:"network_request_made"`
		ResponseExecuted   bool   `json:"response_executed"`
		URLScheme          string `json:"url_scheme"`
		ContentTypeClass   string `json:"content_type_class"`
		Counts             struct {
			Leads   int            `json:"leads"`
			Cookies int            `json:"cookies"`
			ByRule  map[string]int `json:"by_rule"`
		} `json:"counts"`
		Cookies []headeranalysis.CookieSummary `json:"cookies"`
		Leads   []headeranalysis.Lead          `json:"leads"`
		Notes   []string                       `json:"notes"`
	}
	if err := json.Unmarshal([]byte(toolResultText(result)), &out); err != nil {
		t.Fatal(err)
	}
	if out.Provenance != "caller_supplied_header_capture" || out.MachineObserved || out.NetworkRequestMade || out.ResponseExecuted {
		t.Fatalf("unexpected provenance flags: %+v", out)
	}
	if out.URLScheme != "https" || out.ContentTypeClass != "html" {
		t.Fatalf("scheme/type = %q/%q", out.URLScheme, out.ContentTypeClass)
	}
	if out.Counts.Cookies != 1 || len(out.Cookies) != 1 || out.Cookies[0].Name != "sid" || !out.Cookies[0].Secure || out.Cookies[0].HTTPOnly {
		t.Fatalf("cookies = %+v", out.Cookies)
	}
	if out.Counts.Leads != 3 || out.Counts.ByRule[headeranalysis.RuleCSPUnsafeInline] != 1 || out.Counts.ByRule[headeranalysis.RuleCookieMissingHTTPOnly] != 1 || out.Counts.ByRule[headeranalysis.RuleCookieMissingSameSite] != 1 {
		t.Fatalf("counts = %+v leads=%+v", out.Counts, out.Leads)
	}
	if len(out.Notes) == 0 {
		t.Fatal("notes missing")
	}
	text := toolResultText(result)
	for _, leaked := range []string{cookieSecret, "query-secret"} {
		if strings.Contains(text, leaked) {
			t.Fatalf("tool output leaked %q:\n%s", leaked, text)
		}
	}

	again, _, err := server.CallTool(context.Background(), builtin.ToolAnalyzeHTTPHeaders, map[string]interface{}{
		"url": "https://app.example.test/login?token=query-secret#frag",
		"headers": map[string]interface{}{
			"Content-Type":              "text/html; charset=utf-8",
			"Content-Security-Policy":   "default-src 'self'; script-src 'self' 'unsafe-inline'",
			"Strict-Transport-Security": "max-age=31536000",
			"X-Content-Type-Options":    "nosniff",
			"X-Frame-Options":           "DENY",
			"Referrer-Policy":           "no-referrer",
			"Set-Cookie":                []interface{}{"sid=" + cookieSecret + "; Path=/; Secure"},
		},
	})
	if err != nil || again == nil || again.IsError {
		t.Fatalf("second analyze result=%#v err=%v", again, err)
	}
	if toolResultText(result) != toolResultText(again) {
		t.Fatalf("tool output not deterministic:\n%s\n---\n%s", toolResultText(result), toolResultText(again))
	}
}

func TestHeaderAnalysisToolRejectsInvalidInput(t *testing.T) {
	server := mcp.NewServer(zap.NewNop())
	cfg := &config.Config{}
	cfg.HeaderAnalysis.Enabled = true
	registerHeaderAnalysisTools(server, cfg, zap.NewNop())

	cases := []map[string]interface{}{
		{},
		{"headers": map[string]interface{}{}},
		{"headers": "not-an-object"},
		{"headers": map[string]interface{}{"Server": 42}},
		{"headers": map[string]interface{}{"": "value"}},
		{"headers": map[string]interface{}{"Server": []interface{}{"nginx", 1}}},
		{"headers": map[string]interface{}{"Server": strings.Repeat("a", 8192+1)}},
		{"url": 42, "headers": map[string]interface{}{"Server": "nginx"}},
		{"url": strings.Repeat("a", headeranalysis.MaxURLBytes+1), "headers": map[string]interface{}{"Server": "nginx"}},
	}
	for _, args := range cases {
		res, _, err := server.CallTool(context.Background(), builtin.ToolAnalyzeHTTPHeaders, args)
		if err != nil || res == nil || !res.IsError {
			t.Fatalf("invalid args accepted: %#v result=%#v err=%v", args, res, err)
		}
	}
}

func TestHeaderAnalysisToolAuthorizationRequiresAgentExecute(t *testing.T) {
	authorize := mcpToolAuthorizer(nil)
	denied := authctx.WithPrincipal(context.Background(), authctx.NewPrincipal("user", "user", database.RBACScopeAssigned, map[string]bool{"project:read": true}))
	if err := authorize(denied, builtin.ToolAnalyzeHTTPHeaders, nil); err == nil {
		t.Fatal("analyze_http_headers allowed without agent:execute")
	}
	allowed := authctx.WithPrincipal(context.Background(), authctx.NewPrincipal("user", "user", database.RBACScopeAssigned, map[string]bool{"agent:execute": true}))
	if err := authorize(allowed, builtin.ToolAnalyzeHTTPHeaders, nil); err != nil {
		t.Fatalf("analyze_http_headers denied with agent:execute: %v", err)
	}
}

func TestDiscoveryCrawlHeaderAnalysisIntegration(t *testing.T) {
	const cookieSecret = "cookie-secret-value-987"
	fixture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Set-Cookie", "sid="+cookieSecret+"; Path=/; HttpOnly")
		_, _ = w.Write([]byte(`<html><head><title>Header fixture</title></head><body>ok</body></html>`))
	}))
	t.Cleanup(fixture.Close)
	scope := fmt.Sprintf(`{"targets":[%q],"exclude":[]}`, fixture.URL)
	server, ctx, _, _, _ := newDiscoveryEnv(t, true, scope, func(cfg *config.Config) {
		cfg.HeaderAnalysis.Enabled = true
	})
	result, _, err := server.CallTool(ctx, builtin.ToolCrawlSurface, map[string]interface{}{
		"seeds": []interface{}{fixture.URL + "/"},
	})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("crawl result=%#v err=%v text=%s", result, err, toolResultText(result))
	}
	var crawlOut struct {
		HeaderAnalysis headeranalysis.Summary `json:"header_analysis"`
		Note           string                 `json:"header_analysis_note"`
		Limits         struct {
			HeaderAnalysis bool `json:"header_analysis"`
		} `json:"limits"`
	}
	if err := json.Unmarshal([]byte(toolResultText(result)), &crawlOut); err != nil {
		t.Fatalf("decode crawl output: %v\n%s", err, toolResultText(result))
	}
	if !crawlOut.Limits.HeaderAnalysis || crawlOut.Note == "" {
		t.Fatalf("header analysis metadata missing: %+v", crawlOut)
	}
	if crawlOut.HeaderAnalysis.LeadCount == 0 || crawlOut.HeaderAnalysis.CookieCount != 1 || crawlOut.HeaderAnalysis.RuleCounts[headeranalysis.RuleCSPUnsafeInline] != 1 {
		t.Fatalf("unexpected header analysis summary: %+v", crawlOut.HeaderAnalysis)
	}
	if strings.Contains(toolResultText(result), cookieSecret) {
		t.Fatalf("crawl output leaked cookie value:\n%s", toolResultText(result))
	}

	listResult, _, err := server.CallTool(ctx, builtin.ToolListSurfaceNodes, map[string]interface{}{"kind": "page"})
	if err != nil || listResult == nil || listResult.IsError {
		t.Fatalf("list result=%#v err=%v text=%s", listResult, err, toolResultText(listResult))
	}
	listText := toolResultText(listResult)
	if !strings.Contains(listText, "header_analysis") || strings.Contains(listText, cookieSecret) {
		t.Fatalf("listed node header analysis missing or leaked secret:\n%s", listText)
	}
}
