package discovery

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type requestRecorder struct {
	mu       sync.Mutex
	requests map[string]int
}

func newRequestRecorder() *requestRecorder {
	return &requestRecorder{requests: make(map[string]int)}
}

func (r *requestRecorder) hit(method, path string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.requests[method+" "+path]++
}

func (r *requestRecorder) count(method, path string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.requests[method+" "+path]
}

func (r *requestRecorder) total() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	total := 0
	for _, n := range r.requests {
		total += n
	}
	return total
}

func startOutOfScopeServer(t *testing.T, handler http.Handler) *httptest.Server {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.2:0")
	if err != nil {
		t.Skipf("loopback alias 127.0.0.2 unavailable: %v", err)
	}
	srv := httptest.NewUnstartedServer(handler)
	srv.Listener = listener
	srv.Start()
	t.Cleanup(srv.Close)
	return srv
}

func newCrawlFixture(t *testing.T) (main, outside *httptest.Server, rec, outsideRec *requestRecorder) {
	t.Helper()
	rec = newRequestRecorder()
	outsideRec = newRequestRecorder()
	outside = startOutOfScopeServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		outsideRec.hit(r.Method, r.URL.Path)
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><title>Out of scope secret</title></html>"))
	}))
	var mainURL string
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		rec.hit(r.Method, r.URL.Path)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		switch r.URL.Path {
		case "/":
			_, _ = fmt.Fprintf(w, `<!doctype html><html><head><title>Root</title>
<link rel="stylesheet" href="/style.css"><link rel="preload" as="script" href="/app.js"><script src="/app.js"></script></head><body>
<a href="/about">About</a>
<a href="/redirect-in">Redirect in</a>
<a href="/redirect-away">Redirect away</a>
<a href="/openapi.json">API</a>
<a href="%s/leak">External</a>
<a href="http://169.254.169.254/latest/meta-data/">Metadata</a>
<form action="/login" method="post"><input name="user" required><input type="password" name="pass"></form>
<script>fetch("/api/v1/items")</script>
<img src="/img/logo.png">
</body></html>`, outside.URL)
		case "/about":
			_, _ = w.Write([]byte(`<html><title>About</title><a href="/deep">Deep</a></html>`))
		case "/deep":
			_, _ = w.Write([]byte(`<html><title>Deep</title><a href="/deeper">Deeper</a></html>`))
		case "/deeper":
			_, _ = w.Write([]byte(`<html><title>Deeper</title></html>`))
		case "/next":
			_, _ = w.Write([]byte(`<html><title>Next</title></html>`))
		case "/sitemap-extra":
			_, _ = w.Write([]byte(`<html><title>Sitemap extra</title></html>`))
		case "/redirect-in":
			http.Redirect(w, r, "/about", http.StatusFound)
		case "/redirect-away":
			http.Redirect(w, r, outside.URL+"/redirected", http.StatusFound)
		case "/robots.txt":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = fmt.Fprintf(w, "User-agent: *\nDisallow: /private\nSitemap: %s/sitemap.xml\n", mainURL)
		case "/sitemap.xml":
			w.Header().Set("Content-Type", "application/xml")
			_, _ = fmt.Fprintf(w, `<?xml version="1.0"?><urlset><url><loc>%s/sitemap-extra</loc></url></urlset>`, mainURL)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	// The catch-all "/" handler above matches every path, so route the JSON and
	// script handlers explicitly before it to avoid double-counting /openapi.json.
	inner := mux
	final := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/openapi.json":
			rec.hit(r.Method, r.URL.Path)
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"openapi":"3.0.3","info":{"title":"Fixture API","version":"1.0"},"servers":[{"url":"%s"}],"paths":{"/pets":{"get":{},"post":{}},"/pets/{id}":{"delete":{}}}}`, mainURL)
		case "/app.js":
			rec.hit(r.Method, r.URL.Path)
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = w.Write([]byte(`fetch('/api/v1/users'); const staticCss = '/style.css';`))
		case "/style.css":
			rec.hit(r.Method, r.URL.Path)
			w.Header().Set("Content-Type", "text/css")
			_, _ = w.Write([]byte(`body{}`))
		case "/login":
			rec.hit(r.Method, r.URL.Path)
			w.WriteHeader(http.StatusOK)
		default:
			inner.ServeHTTP(w, r)
		}
	})
	main = httptest.NewServer(final)
	t.Cleanup(main.Close)
	mainURL = main.URL
	return main, outside, rec, outsideRec
}

func TestCrawlMapsSurfaceAndEnforcesScope(t *testing.T) {
	main, _, rec, outsideRec := newCrawlFixture(t)
	scopeJSON := fmt.Sprintf(`{"targets":[%q],"exclude":[]}`, main.URL)
	result, err := Crawl(context.Background(), Options{
		ScopeJSON:      scopeJSON,
		Seeds:          []string{main.URL + "/"},
		AllowPrivate:   true,
		MaxPages:       50,
		MaxDepth:       2,
		MaxBodyBytes:   64 * 1024,
		RequestTimeout: 2 * time.Second,
		MaxDuration:    10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.PagesFetched < 4 || result.PagesFetched > 50 {
		t.Fatalf("PagesFetched = %d", result.PagesFetched)
	}
	if result.ErrorCount != 0 {
		t.Fatalf("unexpected crawl errors: %v", result.Errors)
	}
	// The crawler must never submit forms or follow non-GET requests.
	if rec.count(http.MethodPost, "/login") != 0 || rec.count(http.MethodGet, "/login") != 0 {
		t.Fatalf("form action was requested: %#v", rec.requests)
	}
	// Links/redirects to out-of-scope and metadata hosts are refused before a
	// request is sent.
	if outsideRec.total() != 0 {
		t.Fatalf("out-of-scope server received %d request(s)", outsideRec.total())
	}
	if result.SkippedOutOfScope == 0 {
		t.Fatal("expected out-of-scope skips for external link and redirect")
	}
	if result.SkippedUnsafe == 0 {
		t.Fatal("expected unsafe skips for metadata link")
	}
	if result.SkippedDepth == 0 || !result.Truncated {
		t.Fatalf("expected depth truncation: skipped_depth=%d truncated=%v", result.SkippedDepth, result.Truncated)
	}
	// No node may point at the out-of-scope host or the metadata endpoint.
	for _, node := range result.Nodes {
		if strings.Contains(node.URL, "127.0.0.2") {
			t.Fatalf("out-of-scope node recorded: %+v", node)
		}
		if strings.Contains(node.URL, "169.254.169.254") {
			t.Fatalf("metadata node recorded: %+v", node)
		}
	}

	nodesByKey := map[string]*Node{}
	for _, node := range result.Nodes {
		nodesByKey[node.NodeKey] = node
	}
	wantKinds := map[string]map[string]bool{
		KindPage:     {},
		KindEndpoint: {},
		KindForm:     {},
		KindScript:   {},
		KindAsset:    {},
		KindRobots:   {},
		KindSitemap:  {},
		KindAPISpec:  {},
	}
	for _, node := range result.Nodes {
		if _, ok := wantKinds[node.Kind]; ok {
			wantKinds[node.Kind][node.URL] = true
		}
	}
	for kind, urls := range wantKinds {
		if len(urls) == 0 {
			t.Errorf("no nodes found of kind %s", kind)
		}
	}
	if _, ok := nodesByKey[EndpointNodeKey("GET", main.URL+"/pets")]; !ok {
		t.Errorf("missing GET /pets endpoint; endpoints present: %#v", keysOfKind(result.Nodes, KindEndpoint))
	}
	if _, ok := nodesByKey[EndpointNodeKey("POST", main.URL+"/pets")]; !ok {
		t.Errorf("missing POST /pets endpoint; endpoints present: %#v", keysOfKind(result.Nodes, KindEndpoint))
	}
	deleteNode, ok := nodesByKey[EndpointNodeKey("DELETE", main.URL+"/pets/%7Bid%7D")]
	if !ok {
		t.Errorf("missing DELETE /pets/{id} endpoint; endpoints present: %#v", keysOfKind(result.Nodes, KindEndpoint))
	} else if deleteNode.Attributes["spec_path"] != "/pets/{id}" {
		t.Errorf("DELETE endpoint spec_path = %#v, want /pets/{id}", deleteNode.Attributes["spec_path"])
	}
	if _, ok := nodesByKey[EndpointNodeKey("", main.URL+"/api/v1/items")]; !ok {
		t.Errorf("missing inline script endpoint /api/v1/items; endpoints=%#v", keysOfKind(result.Nodes, KindEndpoint))
	}
	foundForm := false
	for _, node := range result.Nodes {
		if node.Kind == KindForm && strings.HasSuffix(node.URL, "/login") && node.Method == "POST" {
			foundForm = true
			attrs, _ := node.Attributes["field_count"].(int)
			if attrs != 2 {
				t.Errorf("form field_count = %#v (%#v)", node.Attributes["field_count"], node.Attributes)
			}
		}
	}
	if !foundForm {
		t.Error("POST /login form was not recorded")
	}
	// Depth > maxDepth: /deeper is discovered as a node but never fetched.
	if rec.count(http.MethodGet, "/deeper") != 0 {
		t.Fatal("/deeper was fetched beyond max_depth")
	}
	// A robots.txt sitemap entry is followed within depth.
	if rec.count(http.MethodGet, "/sitemap-extra") == 0 {
		t.Fatal("sitemap entry /sitemap-extra was not fetched")
	}
	// A script referenced by both a preload link and a <script> tag is fetched
	// exactly once and its static endpoint string is extracted.
	if rec.count(http.MethodGet, "/app.js") != 1 {
		t.Fatalf("/app.js fetched %d time(s), want 1", rec.count(http.MethodGet, "/app.js"))
	}
	if _, ok := nodesByKey[EndpointNodeKey("", main.URL+"/api/v1/users")]; !ok {
		t.Errorf("missing script endpoint /api/v1/users; endpoints present: %#v", keysOfKind(result.Nodes, KindEndpoint))
	}
	// In-scope redirect targets are followed via the redirect edge/queue.
	if rec.count(http.MethodGet, "/about") == 0 {
		t.Fatal("/about not fetched")
	}
	foundRedirect := false
	for _, edge := range result.Edges {
		if edge.Kind == EdgeRedirect {
			foundRedirect = true
		}
	}
	if !foundRedirect {
		t.Fatal("no redirect edge recorded")
	}
	// Crawl result is deterministic in ordering for the same fixture shape.
	result2, err := Crawl(context.Background(), Options{
		ScopeJSON:      scopeJSON,
		Seeds:          []string{main.URL + "/"},
		AllowPrivate:   true,
		MaxPages:       1,
		MaxDepth:       0,
		RequestTimeout: 2 * time.Second,
		MaxDuration:    5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if result2.PagesFetched != 1 || !result2.Truncated || result2.SkippedPageLimit == 0 {
		t.Fatalf("page limit not enforced: fetched=%d truncated=%v skipped=%d", result2.PagesFetched, result2.Truncated, result2.SkippedPageLimit)
	}
}

func keysOfKind(nodes []*Node, kind string) []string {
	var out []string
	for _, node := range nodes {
		if node.Kind == kind {
			out = append(out, node.NodeKey)
		}
	}
	return out
}

func TestCrawlRefusesUnsafeSeedsBeforeAnyRequest(t *testing.T) {
	rec := newRequestRecorder()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.hit(r.Method, r.URL.Path)
		_, _ = w.Write([]byte("<html></html>"))
	}))
	defer server.Close()

	cases := []struct {
		name         string
		scope        string
		seed         string
		allowPrivate bool
		wantErr      error
	}{
		{"empty scope", "", server.URL + "/", true, ErrOutOfScope},
		{"out of scope seed", `{"targets":["example.invalid"]}`, server.URL + "/", true, ErrOutOfScope},
		{"private without allow", fmt.Sprintf(`{"targets":[%q]}`, server.URL), server.URL + "/", false, ErrUnsafeTarget},
		{"metadata despite allow", `{"targets":["169.254.169.254"]}`, "http://169.254.169.254/latest/meta-data/", true, ErrUnsafeTarget},
		{"non-http scheme", fmt.Sprintf(`{"targets":[%q]}`, server.URL), "file:///etc/passwd", true, ErrUnsafeTarget},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Crawl(context.Background(), Options{
				ScopeJSON:    tc.scope,
				Seeds:        []string{tc.seed},
				AllowPrivate: tc.allowPrivate,
			})
			if err == nil || !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
		})
	}
	if rec.total() != 0 {
		t.Fatalf("unsafe/out-of-scope seeds caused %d request(s)", rec.total())
	}
	if _, err := Crawl(context.Background(), Options{ScopeJSON: fmt.Sprintf(`{"targets":[%q]}`, server.URL), Seeds: nil, AllowPrivate: true}); err == nil {
		t.Fatal("crawl with no seeds accepted")
	}
}

func TestCrawlBodyLimitAndDeterministicGraph(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/robots.txt", "/sitemap.xml":
			http.NotFound(w, r)
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<html><head><title>Big</title></head><body>" + strings.Repeat("<p>padding</p>", 400) + `<a href="/next">Next</a></body></html>`))
		default:
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<html><title>Other</title></html>"))
		}
	}))
	defer server.Close()
	opts := Options{
		ScopeJSON:      fmt.Sprintf(`{"targets":[%q]}`, server.URL),
		Seeds:          []string{server.URL + "/"},
		AllowPrivate:   true,
		MaxPages:       10,
		MaxDepth:       1,
		MaxBodyBytes:   1024,
		RequestTimeout: 2 * time.Second,
		MaxDuration:    5 * time.Second,
	}
	r1, err := Crawl(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if !r1.Truncated {
		t.Fatal("expected body truncation flag")
	}
	r2, err := Crawl(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if r1.PagesFetched != r2.PagesFetched || len(r1.Nodes) != len(r2.Nodes) || len(r1.Edges) != len(r2.Edges) {
		t.Fatalf("crawl not deterministic: run1 pages=%d nodes=%d edges=%d run2 pages=%d nodes=%d edges=%d",
			r1.PagesFetched, len(r1.Nodes), len(r1.Edges), r2.PagesFetched, len(r2.Nodes), len(r2.Edges))
	}
	for i := range r1.Nodes {
		if r1.Nodes[i].NodeKey != r2.Nodes[i].NodeKey || r1.Nodes[i].Kind != r2.Nodes[i].Kind {
			t.Fatalf("node %d differs: %+v vs %+v", i, r1.Nodes[i], r2.Nodes[i])
		}
	}
	for i := range r1.Edges {
		if r1.Edges[i].FromKey != r2.Edges[i].FromKey || r1.Edges[i].ToKey != r2.Edges[i].ToKey || r1.Edges[i].Kind != r2.Edges[i].Kind {
			t.Fatalf("edge %d differs: %+v vs %+v", i, r1.Edges[i], r2.Edges[i])
		}
	}
}
