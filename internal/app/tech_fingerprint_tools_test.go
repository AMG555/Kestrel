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
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"

	"go.uber.org/zap"
)

func TestTechFingerprintToolDisabledByDefault(t *testing.T) {
	server := mcp.NewServer(zap.NewNop())
	registerTechFingerprintTools(server, &config.Config{}, zap.NewNop())
	if server.ToolExists(builtin.ToolAnalyzeHTTPFingerprint) {
		t.Fatal("disabled tech_fingerprint registered analyze_http_fingerprint")
	}
	server2 := mcp.NewServer(zap.NewNop())
	registerTechFingerprintTools(server2, nil, zap.NewNop())
	if server2.ToolExists(builtin.ToolAnalyzeHTTPFingerprint) {
		t.Fatal("tech fingerprint tool registered with nil config")
	}
}

func TestTechFingerprintToolReturnsBoundedPassiveDetections(t *testing.T) {
	server := mcp.NewServer(zap.NewNop())
	cfg := &config.Config{}
	cfg.TechFingerprint.Enabled = true
	registerTechFingerprintTools(server, cfg, zap.NewNop())
	if !server.ToolExists(builtin.ToolAnalyzeHTTPFingerprint) {
		t.Fatal("analyze_http_fingerprint not registered when enabled")
	}

	result, _, err := server.CallTool(context.Background(), builtin.ToolAnalyzeHTTPFingerprint, map[string]interface{}{
		"url": "https://example.test/_next/static/app.js?token=url-secret#frag",
		"headers": map[string]interface{}{
			"Server":       "nginx/1.25.3",
			"X-Powered-By": []interface{}{"Express"},
			"Set-Cookie":   "session=cookie-secret; Path=/; HttpOnly",
		},
		"body": `<html><body><div id="__next"></div><script>window.__NEXT_DATA__={}</script></body></html>`,
	})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("analyze result=%#v err=%v text=%s", result, err, toolResultText(result))
	}
	var out struct {
		Provenance         string `json:"provenance"`
		MachineObserved    bool   `json:"machine_observed"`
		NetworkRequestMade bool   `json:"network_request_made"`
		DetectionCount     int    `json:"detection_count"`
		Detections         []struct {
			Name     string `json:"name"`
			Category string `json:"category"`
			Version  string `json:"version"`
		} `json:"detections"`
		BodyScannedBytes int      `json:"body_scanned_bytes"`
		Notes            []string `json:"notes"`
	}
	if err := json.Unmarshal([]byte(toolResultText(result)), &out); err != nil {
		t.Fatal(err)
	}
	if out.Provenance != "caller_supplied_capture" || out.MachineObserved || out.NetworkRequestMade || out.DetectionCount == 0 || len(out.Notes) == 0 {
		t.Fatalf("unexpected payload: %+v", out)
	}
	names := map[string]string{}
	for _, d := range out.Detections {
		names[d.Name] = d.Version
	}
	if names["nginx"] != "1.25.3" || names["Next.js"] != "" {
		t.Fatalf("unexpected detections: %+v", out.Detections)
	}
	if _, ok := names["Express"]; !ok {
		t.Fatalf("Express not detected: %+v", out.Detections)
	}
	if out.BodyScannedBytes != len(`<html><body><div id="__next"></div><script>window.__NEXT_DATA__={}</script></body></html>`) {
		t.Fatalf("body_scanned_bytes = %d", out.BodyScannedBytes)
	}
	text := toolResultText(result)
	if strings.Contains(text, "url-secret") || strings.Contains(text, "cookie-secret") {
		t.Fatalf("tool output leaked sensitive input:\n%s", text)
	}
}

func TestTechFingerprintToolRejectsInvalidInput(t *testing.T) {
	server := mcp.NewServer(zap.NewNop())
	cfg := &config.Config{}
	cfg.TechFingerprint.Enabled = true
	registerTechFingerprintTools(server, cfg, zap.NewNop())

	cases := []map[string]interface{}{
		{},
		{"headers": "not-an-object"},
		{"headers": map[string]interface{}{"Server": 42}},
		{"headers": map[string]interface{}{"": "value"}},
		{"headers": map[string]interface{}{"Server": []interface{}{"nginx", 1}}},
		{"body": 123},
		{"body": strings.Repeat("a", 512*1024+1)},
	}
	for _, args := range cases {
		res, _, err := server.CallTool(context.Background(), builtin.ToolAnalyzeHTTPFingerprint, args)
		if err != nil || res == nil || !res.IsError {
			t.Fatalf("invalid args accepted: %v result=%#v err=%v", args, res, err)
		}
	}
}

func TestTechFingerprintToolAuthorizationRequiresAgentExecute(t *testing.T) {
	authorize := mcpToolAuthorizer(nil)
	denied := authctx.WithPrincipal(context.Background(), authctx.NewPrincipal("user", "user", database.RBACScopeAssigned, map[string]bool{"project:read": true}))
	if err := authorize(denied, builtin.ToolAnalyzeHTTPFingerprint, nil); err == nil {
		t.Fatal("analyze_http_fingerprint allowed without agent:execute")
	}
	allowed := authctx.WithPrincipal(context.Background(), authctx.NewPrincipal("user", "user", database.RBACScopeAssigned, map[string]bool{"agent:execute": true}))
	if err := authorize(allowed, builtin.ToolAnalyzeHTTPFingerprint, nil); err != nil {
		t.Fatalf("analyze_http_fingerprint denied with agent:execute: %v", err)
	}
}

func TestDiscoveryCrawlPassiveFingerprintIntegration(t *testing.T) {
	fixture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Server", "nginx/1.25.3")
		w.Header().Set("X-Powered-By", "Express")
		w.Header().Set("Set-Cookie", "sid=cookie-secret-value; Path=/; HttpOnly")
		_, _ = w.Write([]byte(`<html><head><title>Fingerprint</title></head><body><script>window.__NEXT_DATA__={}</script></body></html>`))
	}))
	t.Cleanup(fixture.Close)
	scope := fmt.Sprintf(`{"targets":[%q],"exclude":[]}`, fixture.URL)
	server, ctx, _, _, _ := newDiscoveryEnv(t, true, scope, func(cfg *config.Config) {
		cfg.TechFingerprint.Enabled = true
	})
	result, _, err := server.CallTool(ctx, builtin.ToolCrawlSurface, map[string]interface{}{
		"seeds": []interface{}{fixture.URL + "/"},
	})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("crawl result=%#v err=%v text=%s", result, err, toolResultText(result))
	}
	var crawlOut struct {
		Technologies    []technologySummary `json:"technologies"`
		FingerprintNote string              `json:"fingerprint_note"`
		Limits          struct {
			TechFingerprint bool `json:"tech_fingerprint"`
		} `json:"limits"`
	}
	if err := json.Unmarshal([]byte(toolResultText(result)), &crawlOut); err != nil {
		t.Fatalf("decode crawl output: %v\n%s", err, toolResultText(result))
	}
	if !crawlOut.Limits.TechFingerprint || crawlOut.FingerprintNote == "" {
		t.Fatalf("fingerprint metadata missing: %+v", crawlOut)
	}
	found := map[string]technologySummary{}
	for _, tech := range crawlOut.Technologies {
		found[tech.Name] = tech
	}
	if found["nginx"].Version != "1.25.3" || found["Express"].Name != "Express" || found["Next.js"].Name != "Next.js" {
		t.Fatalf("unexpected crawl technologies: %+v", crawlOut.Technologies)
	}
	if strings.Contains(toolResultText(result), "cookie-secret-value") {
		t.Fatalf("crawl output leaked cookie value:\n%s", toolResultText(result))
	}

	listResult, _, err := server.CallTool(ctx, builtin.ToolListSurfaceNodes, map[string]interface{}{"kind": "page"})
	if err != nil || listResult == nil || listResult.IsError {
		t.Fatalf("list result=%#v err=%v text=%s", listResult, err, toolResultText(listResult))
	}
	listText := toolResultText(listResult)
	if !strings.Contains(listText, `"technologies"`) || strings.Contains(listText, "cookie-secret-value") {
		t.Fatalf("listed node technologies missing or leaked secret:\n%s", listText)
	}
}
