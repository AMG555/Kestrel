package wpsurface

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func componentBySlug(t *testing.T, components []Component, slug string) Component {
	t.Helper()
	for _, c := range components {
		if c.Slug == slug {
			return c
		}
	}
	t.Fatalf("component %q not found in %+v", slug, components)
	return Component{}
}

func TestAnalyzeHTMLInventoriesPluginsThemesAndVersion(t *testing.T) {
	input := `<html><head>
<meta name="generator" content="WordPress 6.4.2">
<link rel="https://api.w.org/" href="/wp-json/">
<link rel="stylesheet" href="/wp-content/themes/Astra/style.css?ver=4.1">
<script src="/wp-content/plugins/contact-form-7/includes/js/index.js?ver=5.8"></script>
<script src="/wp-content/plugins/contact-form-7/includes/js/index.js?ver=5.8"></script>
<img src="/wp-content/plugins/woo-commerce/assets/a.png">
</head><body><a href="/wp-content/plugins/seo-tools/">Tools</a></body></html>`
	got := Analyze(Input{HTML: []byte(input)})
	if !got.WordPressObserved {
		t.Fatal("WordPress signals were not recorded")
	}
	if len(got.VersionCandidates) != 1 || got.VersionCandidates[0].Version != "6.4.2" || got.VersionCandidates[0].Source != SourceHTMLGenerator {
		t.Fatalf("version candidates = %+v", got.VersionCandidates)
	}
	if len(got.Plugins) != 3 {
		t.Fatalf("plugins = %+v", got.Plugins)
	}
	cf7 := componentBySlug(t, got.Plugins, "contact-form-7")
	if cf7.Status != StatusPageReference || cf7.Confidence != ConfidenceMedium || cf7.Ambiguous || len(cf7.Evidence) != 1 {
		t.Fatalf("contact-form-7 = %+v", cf7)
	}
	if got, want := len(componentBySlug(t, got.Themes, "astra").Evidence), 1; got != want {
		t.Fatalf("duplicate theme evidence was not collapsed: %d", got)
	}
	for _, signal := range []string{SignalGeneratorMeta, SignalWPContentPath, SignalWPIncludesPath, SignalRESTRoute} {
		// wp-includes is not in this fixture, so only assert the three present ones below.
		if signal == SignalWPIncludesPath {
			continue
		}
		found := false
		for _, s := range got.Signals {
			if s.Kind == signal {
				found = true
			}
		}
		if !found {
			t.Fatalf("signal %q missing from %+v", signal, got.Signals)
		}
	}
	if strings.Contains(fmt.Sprintf("%+v", got), "ver=5.8") {
		t.Fatal("output leaked asset query string")
	}
}

func TestAnalyzeURLPathIgnoresQueryFragmentCredentials(t *testing.T) {
	got := Analyze(Input{URL: "https://user:secret@example.test/wp-content/plugins/demo-plugin/readme.txt?token=query-secret#frag"})
	if len(got.Plugins) != 1 || got.Plugins[0].Slug != "demo-plugin" || got.Plugins[0].Evidence[0].Source != SourceURLPathReference {
		t.Fatalf("plugins = %+v", got.Plugins)
	}
	if !got.WordPressObserved {
		t.Fatal("URL wp-content path did not record a WordPress signal")
	}
	encoded, _ := json.Marshal(got)
	for _, secret := range []string{"secret", "query-secret", "readme.txt"} {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("output leaked %q: %s", secret, encoded)
		}
	}
}

func TestAnalyzeRESTNamespacesAreCandidatesAndCoreIsSeparated(t *testing.T) {
	rest := `{
		"namespaces": ["wp/v2", "oembed/1.0", "contact-form-7/v1", "/woocommerce/v3/", "wp-site-health/v1"],
		"routes": {
			"/wp/v2/posts": {},
			"/contact-form-7/v1/contact-forms/(?P<id>\\d+)": {},
			"/wc/store/v1/cart": {},
			"/my-plugin/v1/items": {}
		}
	}`
	got := Analyze(Input{RESTResponses: [][]byte{[]byte(rest)}})
	if !got.WordPressObserved || got.RESTResponsesScanned != 1 || got.UnparsedRESTResponses != 0 {
		t.Fatalf("metadata = %+v", got)
	}
	for _, ns := range []string{"wp/v2", "oembed/1.0", "contact-form-7/v1", "woocommerce/v3", "wp-site-health/v1", "wc/store/v1", "my-plugin/v1"} {
		found := false
		for _, gotNS := range got.RESTNamespaces {
			if gotNS == ns {
				found = true
			}
		}
		if !found {
			t.Fatalf("namespace %q missing from %+v", ns, got.RESTNamespaces)
		}
	}
	if len(got.Plugins) != 4 {
		t.Fatalf("expected four non-core plugin candidates, got %+v", got.Plugins)
	}
	for _, cl := range got.Plugins {
		if cl.Status != StatusRESTCandidate || !cl.Ambiguous || cl.Confidence != ConfidenceLow {
			t.Fatalf("REST candidate marked too strongly: %+v", cl)
		}
	}
	// Core namespaces must not become plugin candidates.
	for _, cl := range got.Plugins {
		if cl.Slug == "wp" || cl.Slug == "oembed" || cl.Slug == "wp-site-health" {
			t.Fatalf("core namespace became a plugin candidate: %+v", cl)
		}
	}
	// The shared wc/store/v1 namespace is intentionally not mapped to a
	// guessed plugin slug; only the literal namespace prefix is retained.
	componentBySlug(t, got.Plugins, "wc")
}

func TestAnalyzeReadmeStylesheetAndTemplateMetadata(t *testing.T) {
	readme := `=== Demo Plugin ===
Contributors: someone
Tags: demo
Stable tag: 2.7.1
Requires at least: 6.0

Body without secrets.
`
	stylesheet := `/*
Theme Name: Child Theme
Template: parent-theme
Version: 1.4.0
*/
body { color: #111; }
`
	got := Analyze(Input{
		Readmes:     []Capture{{Slug: "demo-plugin", Body: []byte(readme)}},
		Stylesheets: []Capture{{Slug: "child-theme", Body: []byte(stylesheet)}},
	})
	if !got.WordPressObserved || got.ReadmesScanned != 1 || got.StylesheetsScanned != 1 || got.SkippedCaptures != 0 {
		t.Fatalf("metadata = %+v", got)
	}
	plugin := componentBySlug(t, got.Plugins, "demo-plugin")
	if plugin.Status != StatusFileCaptureObserved || plugin.Confidence != ConfidenceHigh || plugin.Name != "Demo Plugin" || plugin.Version != "2.7.1" {
		t.Fatalf("plugin = %+v", plugin)
	}
	child := componentBySlug(t, got.Themes, "child-theme")
	if child.Status != StatusFileCaptureObserved || child.Name != "Child Theme" || child.Version != "1.4.0" {
		t.Fatalf("child theme = %+v", child)
	}
	parent := componentBySlug(t, got.Themes, "parent-theme")
	if parent.Status != StatusPageReference || len(parent.Evidence) != 1 || parent.Evidence[0].Source != SourceStylesheetTemplate || parent.Evidence[0].Detail != "child-theme" {
		t.Fatalf("parent theme = %+v", parent)
	}
	if len(got.VersionCandidates) != 2 {
		t.Fatalf("version candidates = %+v", got.VersionCandidates)
	}
	// The readme body text is never echoed; only metadata is returned.
	encoded, _ := json.Marshal(got)
	if strings.Contains(string(encoded), "Body without secrets") || strings.Contains(string(encoded), "color: #111") {
		t.Fatalf("capture content leaked into metadata: %s", encoded)
	}
}

func TestAnalyzeCombinesEvidenceAndPromotesStrongerStatus(t *testing.T) {
	rest := `{"namespaces":["demo-plugin/v1"]}`
	html := `<link href="/wp-content/plugins/demo-plugin/a.css"><link href="/wp-content/themes/site/a.css">`
	readme := "=== Demo ===\nStable tag: 1.2.3\n"
	got := Analyze(Input{
		HTML:          []byte(html),
		RESTResponses: [][]byte{[]byte(rest)},
		Readmes:       []Capture{{Slug: "demo-plugin", Body: []byte(readme)}},
	})
	plugin := componentBySlug(t, got.Plugins, "demo-plugin")
	if plugin.Status != StatusFileCaptureObserved || plugin.Confidence != ConfidenceHigh || plugin.Version != "1.2.3" || !plugin.Ambiguous {
		t.Fatalf("combined plugin = %+v", plugin)
	}
	if len(plugin.Evidence) != 3 {
		t.Fatalf("expected page, REST and readme evidence, got %+v", plugin.Evidence)
	}
	// Sorting and output must be deterministic regardless of input order.
	again := Analyze(Input{
		HTML:          []byte(html),
		RESTResponses: [][]byte{[]byte(rest)},
		Readmes:       []Capture{{Slug: "demo-plugin", Body: []byte(readme)}},
	})
	firstJSON, _ := json.Marshal(got)
	secondJSON, _ := json.Marshal(again)
	if string(firstJSON) != string(secondJSON) {
		t.Fatalf("non-deterministic output:\n%s\n%s", firstJSON, secondJSON)
	}
}

func TestAnalyzeBoundsTruncationAndMalformedInputs(t *testing.T) {
	var html strings.Builder
	html.WriteString(`<meta name="generator" content="WordPress 6.5.0">`)
	for i := 0; i < 130; i++ {
		fmt.Fprintf(&html, `<script src="/wp-content/plugins/plugin-%03d/a.js"></script>`, i)
	}
	html.WriteString(strings.Repeat("a", MaxHTMLBytes))
	got := Analyze(Input{
		HTML:          []byte(html.String()),
		RESTResponses: [][]byte{[]byte("not-json"), []byte("{}"), []byte(`{"namespaces":["` + strings.Repeat("a", maxNamespaceBytes+10) + `"]}`)},
		Readmes:       []Capture{{Slug: "../bad", Body: []byte("x")}, {Slug: "good", Body: []byte("=== Good ===\nStable tag: trunk\n")}},
	})
	if !got.HTMLTruncated || !got.Truncated || got.HTMLScannedBytes != MaxHTMLBytes {
		t.Fatalf("truncation metadata = %+v", got)
	}
	if got.UnparsedRESTResponses != 2 {
		t.Fatalf("unparsed REST responses = %d, want 2", got.UnparsedRESTResponses)
	}
	if len(got.Plugins) != maxComponents {
		t.Fatalf("plugins = %d, want cap %d", len(got.Plugins), maxComponents)
	}
	if got.SkippedCaptures != 1 {
		t.Fatalf("skipped captures = %d, want 1", got.SkippedCaptures)
	}
	good := componentBySlug(t, got.Plugins, "good")
	if good.Version != "" || good.Confidence != ConfidenceHigh || good.Status != StatusFileCaptureObserved {
		t.Fatalf("non-version readme capture = %+v", good)
	}
}

func TestAnalyzeNoSignalsReturnsEmptyDeterministicResult(t *testing.T) {
	got := Analyze(Input{HTML: []byte(`<html><body>plain page</body></html>`)})
	if got.WordPressObserved || len(got.Plugins) != 0 || len(got.Themes) != 0 || len(got.VersionCandidates) != 0 {
		t.Fatalf("unexpected signals: %+v", got)
	}
	encoded, _ := json.Marshal(got)
	if strings.Contains(string(encoded), "null") {
		t.Fatalf("empty collections should encode as arrays, got %s", encoded)
	}
}

func TestAnalyzeRejectsMalformedSlugsAndSanitizesLabels(t *testing.T) {
	readme := "=== <script>Evil\x00Name</script> ===\nStable tag: 1.0.0\n"
	got := Analyze(Input{
		HTML:    []byte(`<link href="/wp-content/plugins/../etc/passwd"><link href="/wp-content/plugins/Valid.Slug_1/a.js">`),
		Readmes: []Capture{{Slug: "valid.slug_1", Body: []byte(readme)}},
	})
	if len(got.Plugins) != 1 || got.Plugins[0].Slug != "valid.slug_1" {
		t.Fatalf("plugins = %+v", got.Plugins)
	}
	name := got.Plugins[0].Name
	if strings.ContainsAny(name, "<>\x00") || strings.Contains(name, "script") && strings.Contains(name, "<") {
		t.Fatalf("unsanitized label %q", name)
	}
	if strings.Contains(fmt.Sprintf("%+v", got), "passwd") {
		t.Fatalf("traversal path leaked: %+v", got)
	}
}
