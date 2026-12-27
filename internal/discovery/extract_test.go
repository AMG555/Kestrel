package discovery

import (
	"strings"
	"testing"
)

func TestExtractHTMLFindsLinksFormsScriptsAssetsAndMeta(t *testing.T) {
	body := `<!doctype html><html><head><title>  Home   Page </title>
<base href="/app/">
<link rel="stylesheet" href="/static/site.css">
<link rel="icon" href="favicon.ico">
<meta http-equiv="refresh" content="5; url=/next">
</head><body>
<a href="/about?x=1#frag">About <span>us</span></a>
<a href="#local">Skip</a>
<iframe src="/frame"></iframe>
<script src="/js/app.js"></script>
<script>fetch("/api/v1/items")</script>
<img src="/img/logo.png">
<form action="/login" method="post" enctype="application/x-www-form-urlencoded">
  <input name="user" required>
  <input type="password" name="pass">
  <select name="role"></select>
  <textarea name="note"></textarea>
  <button type="submit" name="go">Go</button>
</form>
</body></html>`
	ex, err := extractHTML([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if ex.Title != "Home Page" {
		t.Fatalf("title = %q", ex.Title)
	}
	if ex.BaseHref != "/app/" {
		t.Fatalf("base href = %q", ex.BaseHref)
	}
	if len(ex.InlineScripts) != 1 || !strings.Contains(ex.InlineScripts[0], "/api/v1/items") {
		t.Fatalf("inline scripts = %#v", ex.InlineScripts)
	}
	if len(ex.Forms) != 1 {
		t.Fatalf("forms = %#v", ex.Forms)
	}
	form := ex.Forms[0]
	if form.Action != "/login" || form.Method != "POST" || form.Enctype != "application/x-www-form-urlencoded" {
		t.Fatalf("form = %#v", form)
	}
	if len(form.Inputs) != 5 {
		t.Fatalf("form inputs = %#v", form.Inputs)
	}
	if form.Inputs[0].Name != "user" || form.Inputs[0].Type != "text" || !form.Inputs[0].Required {
		t.Fatalf("first input = %#v", form.Inputs[0])
	}
	if form.Inputs[1].Type != "password" || form.Inputs[2].Type != "select" || form.Inputs[3].Type != "textarea" || form.Inputs[4].Type != "submit" {
		t.Fatalf("input types = %#v", form.Inputs)
	}
	refs := map[string]extractedRef{}
	for _, ref := range ex.Refs {
		refs[ref.RawURL] = ref
	}
	for raw, want := range map[string]struct {
		kind string
		edge string
	}{
		"/about?x=1#frag":  {KindPage, EdgeLink},
		"/frame":           {KindPage, EdgeIframe},
		"/js/app.js":       {KindScript, EdgeScript},
		"/static/site.css": {KindAsset, EdgeAsset},
		"favicon.ico":      {KindAsset, EdgeAsset},
		"/img/logo.png":    {KindAsset, EdgeAsset},
		"/next":            {KindPage, EdgeLink},
	} {
		ref, ok := refs[raw]
		if !ok {
			t.Errorf("missing ref %q (have %#v)", raw, refs)
			continue
		}
		if ref.Kind != want.kind || ref.EdgeKind != want.edge {
			t.Errorf("ref %q = kind %s edge %s, want %s/%s", raw, ref.Kind, ref.EdgeKind, want.kind, want.edge)
		}
	}
	if _, ok := refs["#local"]; ok {
		t.Error("fragment-only link should not be extracted")
	}
}

func TestExtractRobotsAndSitemap(t *testing.T) {
	sitemaps, disallow, allow := parseRobotsTxt([]byte(`
# comment
User-agent: *
Disallow: /private # trailing comment
Allow: /public
Sitemap: https://example.com/sitemap.xml
SITEMAP: https://example.com/s2.xml
`))
	if len(sitemaps) != 2 || sitemaps[0] != "https://example.com/sitemap.xml" || sitemaps[1] != "https://example.com/s2.xml" {
		t.Fatalf("sitemaps = %#v", sitemaps)
	}
	if len(disallow) != 1 || disallow[0] != "/private" {
		t.Fatalf("disallow = %#v", disallow)
	}
	if len(allow) != 1 || allow[0] != "/public" {
		t.Fatalf("allow = %#v", allow)
	}

	urls, childMaps, truncated, err := extractSitemap([]byte(`<?xml version="1.0"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:image="http://www.google.com/schemas/sitemap-image/1.1">
  <url><loc>https://example.com/a</loc><image:loc>https://cdn.example.com/a.png</image:loc></url>
  <url><loc>https://example.com/b</loc></url>
</urlset>`))
	if err != nil || truncated {
		t.Fatalf("urlset err=%v truncated=%v", err, truncated)
	}
	if len(urls) != 2 || urls[0] != "https://example.com/a" || urls[1] != "https://example.com/b" {
		t.Fatalf("sitemap urls = %#v", urls)
	}
	if len(childMaps) != 0 {
		t.Fatalf("urlset child maps = %#v", childMaps)
	}

	_, childMaps, _, err = extractSitemap([]byte(`<sitemapindex>
  <sitemap><loc>https://example.com/s1.xml</loc></sitemap>
  <sitemap><loc>https://example.com/s2.xml</loc></sitemap>
</sitemapindex>`))
	if err != nil || len(childMaps) != 2 || childMaps[1] != "https://example.com/s2.xml" {
		t.Fatalf("sitemap index = %#v err=%v", childMaps, err)
	}
}

func TestExtractAPISpecEndpoints(t *testing.T) {
	data := []byte(`openapi: 3.0.3
info:
  title: Pets
  version: 1.2.0
servers:
  - url: https://api.example.com/v1
paths:
  /pets:
    get:
      summary: list
    post:
      summary: create
  /pets/{id}:
    parameters: []
    delete:
      summary: delete
`)
	info, err := extractAPISpec(data)
	if err != nil {
		t.Fatal(err)
	}
	if info.Title != "Pets" || info.Version != "1.2.0" || len(info.BaseURLs) != 1 || info.BaseURLs[0] != "https://api.example.com/v1" {
		t.Fatalf("spec info = %#v", info)
	}
	if len(info.Endpoints) != 3 {
		t.Fatalf("endpoints = %#v", info.Endpoints)
	}
	got := map[string]bool{}
	for _, ep := range info.Endpoints {
		got[ep.Method+" "+ep.Path] = true
	}
	for _, want := range []string{"GET /pets", "POST /pets", "DELETE /pets/{id}"} {
		if !got[want] {
			t.Errorf("missing endpoint %q in %#v", want, info.Endpoints)
		}
	}
	if _, ok := parseAPISpecIfPresent([]byte(`<html><body>no spec</body></html>`)); ok {
		t.Fatal("HTML page was classified as an API spec")
	}

	postman := []byte(`{"info":{"name":"Postman Pets","version":"2.1","schema":"https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},"variable":[{"key":"baseUrl","value":"https://api.example.com/v1"}],"item":[{"name":"Pets","item":[{"name":"List","request":{"method":"GET","url":"{{baseUrl}}/pets"}},{"name":"Delete","request":{"method":"DELETE","url":"{{baseUrl}}/pets/:id"}}]}]}`)
	postmanInfo, ok := parseAPISpecIfPresent(postman)
	if !ok || postmanInfo == nil {
		t.Fatal("Postman Collection v2.1 was not classified as an API spec")
	}
	if postmanInfo.Title != "Postman Pets" || len(postmanInfo.BaseURLs) != 1 || postmanInfo.BaseURLs[0] != "https://api.example.com/v1" {
		t.Fatalf("Postman spec info = %#v", postmanInfo)
	}
	postmanEndpoints := map[string]bool{}
	for _, ep := range postmanInfo.Endpoints {
		postmanEndpoints[ep.Method+" "+ep.Path] = true
	}
	for _, want := range []string{"GET /pets", "DELETE /pets/{id}"} {
		if !postmanEndpoints[want] {
			t.Errorf("missing Postman endpoint %q in %#v", want, postmanInfo.Endpoints)
		}
	}
}

func TestExtractScriptRefs(t *testing.T) {
	js := []byte(`const a = "https://api.example.com/v1/users"; const b = fetch('/api/v2/orders?limit=5'); const c = "/static/app.css"; const d = "https://api.example.com/v1/users";`)
	refs := extractScriptRefs(js)
	if len(refs.URLs) != 1 || refs.URLs[0] != "https://api.example.com/v1/users" {
		t.Fatalf("script URLs = %#v", refs.URLs)
	}
	if len(refs.Paths) != 1 || refs.Paths[0] != "/api/v2/orders?limit=5" {
		t.Fatalf("script paths = %#v", refs.Paths)
	}
}
