package app

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"kestrel/internal/config"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"

	"go.uber.org/zap"
)

func TestWebSearchToolDisabledByDefault(t *testing.T) {
	server := mcp.NewServer(zap.NewNop())
	cfg := &config.Config{}
	registerWebSearchTools(server, cfg, zap.NewNop())
	if server.ToolExists(builtin.ToolWebSearch) {
		t.Fatal("disabled web search registered web_search")
	}
}

func TestWebSearchToolReturnsBoundedResults(t *testing.T) {
	var gotQuery, gotToken string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.Query().Get("q")
		gotToken = r.Header.Get("X-Subscription-Token")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"web": map[string]interface{}{"results": []map[string]string{
				{"title": "Docs", "url": "https://example.test/docs", "description": "How the app works"},
				{"title": "Advisory", "url": "https://example.test/cve", "description": "A CVE writeup"},
			}},
		})
	}))
	defer srv.Close()

	server := mcp.NewServer(zap.NewNop())
	cfg := &config.Config{WebSearch: config.WebSearchConfig{
		Enabled:  true,
		Provider: "brave",
		APIKey:   "test-key",
		BaseURL:  srv.URL,
	}}
	registerWebSearchTools(server, cfg, zap.NewNop())

	result, _, err := server.CallTool(context.Background(), builtin.ToolWebSearch, map[string]interface{}{
		"query": "example app docs",
		"limit": 1,
	})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("web_search result=%#v err=%v", result, err)
	}
	text := toolResultText(result)
	if gotQuery != "example app docs" || gotToken != "test-key" {
		t.Fatalf("request query=%q token=%q", gotQuery, gotToken)
	}
	if !strings.Contains(text, "https://example.test/docs") || strings.Contains(text, "https://example.test/cve") {
		t.Fatalf("result not limited/rendered as expected:\n%s", text)
	}
	if !strings.Contains(text, "untrusted data") {
		t.Fatalf("result lacks untrusted-data reminder:\n%s", text)
	}
	if strings.Contains(text, "test-key") {
		t.Fatalf("tool output leaked API key:\n%s", text)
	}

	// Missing query is refused without dialing.
	result, _, err = server.CallTool(context.Background(), builtin.ToolWebSearch, map[string]interface{}{"query": "  "})
	if err != nil || result == nil || !result.IsError {
		t.Fatalf("empty query should be an error: result=%#v err=%v", result, err)
	}
}
