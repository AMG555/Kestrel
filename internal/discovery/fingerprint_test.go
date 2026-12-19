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

	"kestrel/internal/techfingerprint"
)

func TestCrawlPassiveFingerprintOptIn(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Server", "nginx/1.25.3")
		w.Header().Set("Set-Cookie", "sid=cookie-secret-value; Path=/; HttpOnly")
		_, _ = w.Write([]byte(`<html><head><title>Root</title></head><body><div data-v-app></div></body></html>`))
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
		if _, ok := rootOff.Attributes["technologies"]; ok {
			t.Fatal("passive fingerprints attached when PassiveFingerprint is false")
		}
	}

	baseOpts.PassiveFingerprint = true
	on, err := Crawl(context.Background(), baseOpts)
	if err != nil {
		t.Fatal(err)
	}
	rootOn := findNodeByURL(t, on.Nodes, server.URL+"/")
	raw, ok := rootOn.Attributes["technologies"]
	if !ok {
		t.Fatalf("technologies missing from node attributes: %+v", rootOn.Attributes)
	}
	detections, ok := raw.([]techfingerprint.Detection)
	if !ok {
		t.Fatalf("technologies attribute type = %T", raw)
	}
	names := map[string]string{}
	for _, d := range detections {
		names[d.Name] = d.Version
	}
	if names["nginx"] != "1.25.3" {
		t.Fatalf("nginx detection = %+v", detections)
	}
	if _, ok := names["Vue.js"]; !ok {
		t.Fatalf("Vue.js detection missing: %+v", detections)
	}
	encoded, err := json.Marshal(rootOn.Attributes)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "cookie-secret-value") {
		t.Fatalf("attributes persisted a cookie value: %s", encoded)
	}
}

func findNodeByURL(t *testing.T, nodes []*Node, target string) *Node {
	t.Helper()
	for _, node := range nodes {
		if node != nil && node.URL == target {
			return node
		}
	}
	t.Fatalf("node %s not found", target)
	return nil
}
