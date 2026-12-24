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

	"kestrel/internal/headeranalysis"
)

func TestCrawlHeaderAnalysisOptIn(t *testing.T) {
	const cookieSecret = "s3cr3t-cookie-value-987654"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "script-src 'self' 'unsafe-inline'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Set-Cookie", "sid="+cookieSecret+"; Path=/; HttpOnly")
		_, _ = w.Write([]byte(`<html><head><title>Header</title></head><body>ok</body></html>`))
	}))
	t.Cleanup(server.Close)
	scopeJSON := fmt.Sprintf(`{"targets":[%q]}`, server.URL)

	baseOpts := Options{
		ScopeJSON:      scopeJSON,
		Seeds:          []string{server.URL + "/"},
		AllowPrivate:   true,
		MaxPages:       1,
		MaxDepth:       0,
		MaxBodyBytes:   64 * 1024,
		RequestTimeout: 2 * time.Second,
		MaxDuration:    5 * time.Second,
	}
	off, err := Crawl(context.Background(), baseOpts)
	if err != nil {
		t.Fatal(err)
	}
	rootOff := findNodeByURL(t, off.Nodes, server.URL+"/")
	if rootOff.Attributes != nil {
		if _, ok := rootOff.Attributes["header_analysis"]; ok {
			t.Fatal("header analysis attached when HeaderAnalysis is false")
		}
	}

	baseOpts.HeaderAnalysis = true
	on, err := Crawl(context.Background(), baseOpts)
	if err != nil {
		t.Fatal(err)
	}
	rootOn := findNodeByURL(t, on.Nodes, server.URL+"/")
	raw, ok := rootOn.Attributes["header_analysis"]
	if !ok {
		t.Fatalf("header_analysis missing from node attributes: %+v", rootOn.Attributes)
	}
	summary, ok := raw.(headeranalysis.Summary)
	if !ok {
		t.Fatalf("header_analysis attribute type = %T", raw)
	}
	if summary.LeadCount == 0 || summary.CookieCount != 1 {
		t.Fatalf("header summary = %+v", summary)
	}
	if summary.RuleCounts[headeranalysis.RuleCSPUnsafeInline] != 1 || summary.RuleCounts[headeranalysis.RuleCookieMissingSecure] != 0 {
		// The fixture is served over plaintext http, so Secure is not required.
		t.Fatalf("header rule counts = %+v", summary.RuleCounts)
	}
	if summary.RuleCounts[headeranalysis.RuleCookieMissingHTTPOnly] != 0 {
		t.Fatalf("httponly cookie wrongly flagged: %+v", summary.RuleCounts)
	}
	encoded, err := json.Marshal(rootOn.Attributes)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), cookieSecret) {
		t.Fatalf("attributes persisted a cookie value: %s", encoded)
	}
}
