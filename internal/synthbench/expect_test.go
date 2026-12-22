package synthbench

import (
	"encoding/json"
	"strings"
	"testing"

	"kestrel/internal/discovery"
)

func TestBuildExpectationsIsDeterministicGroundTruth(t *testing.T) {
	nodes, edges, titles, roots := buildExpectations("http://127.0.0.2:9000", 2)
	if len(roots) != 2 {
		t.Fatalf("root count = %d", len(roots))
	}
	// 13 planted node units per site plus origin robots+sitemap.
	if len(nodes) != 13*2+2 {
		t.Fatalf("node units = %d, want %d", len(nodes), 13*2+2)
	}
	// 13 planted edges per site plus robots->sitemap.
	if len(edges) != 13*2+1 {
		t.Fatalf("edge units = %d, want %d", len(edges), 13*2+1)
	}
	if len(titles) != 4*2 {
		t.Fatalf("titles = %d, want 8", len(titles))
	}
	for _, unit := range []string{
		"page|http://127.0.0.2:9000/sites/0000/",
		"script|http://127.0.0.2:9000/sites/0001/app.js",
		"asset|http://127.0.0.2:9000/sites/0000/style.css",
		"api_spec|http://127.0.0.2:9000/sites/0001/api.json",
		"form|POST|http://127.0.0.2:9000/sites/0000/submit|password,username",
		"endpoint|ANY|http://127.0.0.2:9000/sites/0000/status",
		"endpoint|GET|http://127.0.0.2:9000/sites/0000/api/items",
		"endpoint|POST|http://127.0.0.2:9000/sites/0001/api/items",
		"robots|http://127.0.0.2:9000/robots.txt",
		"sitemap|http://127.0.0.2:9000/sitemap.xml",
	} {
		if _, ok := nodes[unit]; !ok {
			t.Errorf("expected node missing: %s", unit)
		}
	}
	foundFormEdge := false
	for u := range edges {
		if strings.Contains(u, "/sites/0000/") && strings.Contains(u, "|form|") && strings.Contains(u, "/submit") {
			foundFormEdge = true
			break
		}
	}
	if !foundFormEdge {
		t.Errorf("expected form edge missing")
	}
}

func TestNodeUnitAndFormFieldNormalization(t *testing.T) {
	formNode := &discovery.Node{
		Kind:   discovery.KindForm,
		URL:    "http://example.test/submit",
		Method: "post",
		Attributes: map[string]interface{}{
			"inputs": []discovery.FormInput{{Name: "username"}, {Name: "password"}, {Name: "username"}},
		},
	}
	if got := nodeUnit(formNode); got != "form|POST|http://example.test/submit|password,username" {
		t.Fatalf("form node unit = %q", got)
	}
	// JSON-decoded attributes arrive as []interface{} maps; the unit must match.
	raw, err := json.Marshal(formNode.Attributes)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]interface{}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	formNode.Attributes = decoded
	if got := nodeUnit(formNode); got != "form|POST|http://example.test/submit|password,username" {
		t.Fatalf("decoded form node unit = %q", got)
	}
	endpoint := &discovery.Node{Kind: discovery.KindEndpoint, URL: "http://example.test/api", Method: " get "}
	if got := nodeUnit(endpoint); got != "endpoint|GET|http://example.test/api" {
		t.Fatalf("endpoint unit = %q", got)
	}
	if got := nodeUnit(nil); got != "" {
		t.Fatalf("nil node unit = %q", got)
	}
	if got := edgeUnit(nil, endpoint, "link"); got != "" {
		t.Fatalf("nil edge unit = %q", got)
	}
}
