package discovery

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"kestrel/internal/jsanalyze"
)

func TestCrawlJavaScriptAnalysisOptIn(t *testing.T) {
	secretValue := "s3cr3t-value-987654"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(`<html><head><title>Root</title></head><body><script src="/app.js"></script><script>fetch("/api/inline"); el.innerHTML = location.hash;</script></body></html>`))
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = w.Write([]byte("fetch(\"/api/from-script?token=hidden\");\nconst cfg = { password: \"" + secretValue + "\" };\n//# sourceMappingURL=app.js.map\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	scopeJSON := fmt.Sprintf(`{"targets":[%q]}`, server.URL)

	baseOpts := Options{
		ScopeJSON:      scopeJSON,
		Seeds:          []string{server.URL + "/"},
		AllowPrivate:   true,
		MaxPages:       5,
		MaxDepth:       2,
		MaxBodyBytes:   64 * 1024,
		RequestTimeout: 2 * time.Second,
		MaxDuration:    5 * time.Second,
	}
	off, err := Crawl(context.Background(), baseOpts)
	if err != nil {
		t.Fatal(err)
	}
	for _, node := range off.Nodes {
		if node == nil || node.Attributes == nil {
			continue
		}
		for _, key := range []string{"javascript_analysis", "inline_javascript_analysis"} {
			if _, ok := node.Attributes[key]; ok {
				t.Fatalf("script analysis attribute %q attached when ScriptAnalysis is false: %+v", key, node.URL)
			}
		}
	}

	baseOpts.ScriptAnalysis = true
	on, err := Crawl(context.Background(), baseOpts)
	if err != nil {
		t.Fatal(err)
	}
	scriptNode := findNodeByURL(t, on.Nodes, server.URL+"/app.js")
	raw, ok := scriptNode.Attributes["javascript_analysis"]
	if !ok {
		t.Fatalf("javascript_analysis missing from script node attributes: %+v", scriptNode.Attributes)
	}
	summary, ok := raw.(jsanalyze.Summary)
	if !ok {
		t.Fatalf("javascript_analysis attribute type = %T", raw)
	}
	if summary.EndpointCount != 1 || summary.SecretCandidateCount != 1 || summary.SourceMapCount != 1 {
		t.Fatalf("script summary = %+v", summary)
	}
	if len(summary.QueryParameters) != 1 || summary.QueryParameters[0] != "token" {
		t.Fatalf("script query parameters = %v", summary.QueryParameters)
	}
	if len(summary.SecretCandidatePatterns) != 1 || summary.SecretCandidatePatterns[0] != "generic_secret_assignment" {
		t.Fatalf("script secret patterns = %v", summary.SecretCandidatePatterns)
	}

	rootNode := findNodeByURL(t, on.Nodes, server.URL+"/")
	inlineRaw, ok := rootNode.Attributes["inline_javascript_analysis"]
	if !ok {
		t.Fatalf("inline_javascript_analysis missing from root attributes: %+v", rootNode.Attributes)
	}
	inlineSummary, ok := inlineRaw.(jsanalyze.Summary)
	if !ok {
		t.Fatalf("inline_javascript_analysis attribute type = %T", inlineRaw)
	}
	if inlineSummary.BlocksAnalyzed != 1 || inlineSummary.EndpointCount != 1 || inlineSummary.DOMXSSLeadCount != 1 {
		t.Fatalf("inline summary = %+v", inlineSummary)
	}
	if len(inlineSummary.DOMXSSPairs) != 1 || inlineSummary.DOMXSSPairs[0] != "location.hash->innerHTML" {
		t.Fatalf("inline dom xss pairs = %v", inlineSummary.DOMXSSPairs)
	}

	encoded, err := json.Marshal(on.Nodes)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), secretValue) {
		t.Fatalf("crawl nodes leaked script secret value: %s", encoded)
	}
}
