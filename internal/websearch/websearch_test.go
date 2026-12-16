package websearch

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBraveSearch(t *testing.T) {
	var gotPath, gotQuery, gotToken string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotQuery = r.URL.Query().Get("q")
		gotToken = r.Header.Get("X-Subscription-Token")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"web": map[string]interface{}{"results": []map[string]string{
				{"title": "Example\n  result", "url": "https://example.test/a", "description": "A snippet with\x07 control chars"},
				{"title": "Second", "url": "https://example.test/b", "description": "B"},
				{"title": "Third", "url": "https://example.test/c", "description": "C"},
			}},
		})
	}))
	defer srv.Close()

	c, err := New(Config{Provider: "brave", APIKey: "secret-key", BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if c.EndpointHost() != strings.TrimPrefix(srv.URL, "http://") {
		t.Fatalf("EndpointHost = %q", c.EndpointHost())
	}
	results, err := c.Search(context.Background(), "site:example.test open redirect", 2)
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != "/res/v1/web/search" || gotQuery != "site:example.test open redirect" || gotToken != "secret-key" {
		t.Fatalf("request path=%q query=%q token=%q", gotPath, gotQuery, gotToken)
	}
	if len(results) != 2 {
		t.Fatalf("results = %d, want 2 (limit)", len(results))
	}
	if results[0].Title != "Example result" {
		t.Errorf("title not cleaned: %q", results[0].Title)
	}
	if strings.Contains(results[0].Snippet, "\x07") {
		t.Errorf("snippet kept control char: %q", results[0].Snippet)
	}
}

func TestTavilySearch(t *testing.T) {
	var auth, body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		raw, _ := io.ReadAll(r.Body)
		body = string(raw)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"results": []map[string]string{
				{"title": "CVE page", "url": "https://example.test/cve", "content": "details"},
			},
		})
	}))
	defer srv.Close()

	c, err := New(Config{Provider: "tavily", APIKey: "tvly-key", BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	results, err := c.Search(context.Background(), "CVE-2024-0000", 3)
	if err != nil {
		t.Fatal(err)
	}
	if auth != "Bearer tvly-key" {
		t.Fatalf("Authorization = %q", auth)
	}
	if !strings.Contains(body, `"query":"CVE-2024-0000"`) || !strings.Contains(body, `"max_results":3`) {
		t.Fatalf("body = %s", body)
	}
	if len(results) != 1 || results[0].URL != "https://example.test/cve" {
		t.Fatalf("results = %+v", results)
	}
}

func TestSearchErrorsDoNotLeakKey(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "upstream failure", http.StatusBadGateway)
	}))
	defer srv.Close()
	c, err := New(Config{Provider: "brave", APIKey: "super-secret", BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Search(context.Background(), "x", 1)
	if err == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(err.Error(), "super-secret") {
		t.Fatalf("error leaked the key: %v", err)
	}
	if !strings.Contains(err.Error(), "502") {
		t.Fatalf("error missing status: %v", err)
	}
}

func TestNewValidation(t *testing.T) {
	if _, err := New(Config{Provider: "brave"}); err == nil {
		t.Fatal("missing api key must fail")
	}
	if _, err := New(Config{Provider: "nope", APIKey: "k"}); err == nil {
		t.Fatal("unsupported provider must fail")
	}
	c, err := New(Config{APIKey: "k"})
	if err != nil {
		t.Fatal(err)
	}
	if c.Provider() != "brave" {
		t.Fatalf("default provider = %q", c.Provider())
	}
	if c.EndpointHost() != "api.search.brave.com" {
		t.Fatalf("default endpoint host = %q", c.EndpointHost())
	}
}
