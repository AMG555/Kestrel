// Package wpsurface performs deterministic, local-only passive inventory of
// WordPress component references in caller-supplied captures.
//
// It never sends a network request and never verifies that a plugin, theme or
// version is active. Captures are expected to come from a page response, REST
// route index, plugin readme or theme stylesheet that the caller already
// obtained in scope. Component references are passive hints and can be stale,
// shared, bundled or spoofed; REST namespaces in particular are candidates,
// not installation proof, because multiple plugins can share a namespace.
package wpsurface

import (
	"bytes"
	"encoding/json"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// MaxHTMLBytes bounds an inspected page HTML capture.
	MaxHTMLBytes = 1 << 20
	// MaxRESTBytes bounds each REST route-index response capture.
	MaxRESTBytes = 512 * 1024
	// MaxReadmeBytes bounds each plugin readme capture.
	MaxReadmeBytes = 256 * 1024
	// MaxStylesheetBytes bounds each theme stylesheet capture.
	MaxStylesheetBytes = 128 * 1024
	// MaxURLBytes bounds the optional URL hint.
	MaxURLBytes = 2048

	MaxRESTResponses = 8
	MaxReadmes       = 16
	MaxStylesheets   = 16

	maxComponents        = 100
	maxRESTNamespaces    = 50
	maxVersionCandidates = 20
	maxEvidencePerItem   = 6
	maxNamespaceBytes    = 128
	maxLabelBytes        = 120
	maxVersionBytes      = 32
	maxSignals           = 32
)

// Closed component status vocabulary.
const (
	StatusFileCaptureObserved = "file_capture_observed"
	StatusPageReference       = "page_reference"
	StatusRESTCandidate       = "rest_candidate"
)

// Closed evidence-source vocabulary.
const (
	SourceHTMLGenerator      = "html_generator_meta"
	SourceHTMLPluginPath     = "html_plugin_path_reference"
	SourceHTMLThemePath      = "html_theme_path_reference"
	SourceURLPathReference   = "url_path_reference"
	SourceRESTNamespace      = "rest_namespace_candidate"
	SourcePluginReadme       = "plugin_readme_capture"
	SourceThemeStylesheet    = "theme_stylesheet_capture"
	SourceStylesheetTemplate = "stylesheet_template_reference"
)

// Closed confidence vocabulary.
const (
	ConfidenceHigh   = "high"
	ConfidenceMedium = "medium"
	ConfidenceLow    = "low"
)

// Closed WordPress signal vocabulary.
const (
	SignalGeneratorMeta   = "generator_meta"
	SignalWPContentPath   = "wp_content_reference"
	SignalWPIncludesPath  = "wp_includes_reference"
	SignalRESTRoute       = "rest_route_reference"
	SignalPluginReadme    = "plugin_readme_structure"
	SignalThemeStylesheet = "theme_stylesheet_structure"
	SignalRESTNamespaces  = "rest_namespace_index"
)

// Capture is a named text capture for a plugin readme or theme stylesheet.
type Capture struct {
	Slug string
	Body []byte
}

// Input is a set of caller-supplied passive captures. No field triggers I/O.
type Input struct {
	URL           string
	HTML          []byte
	RESTResponses [][]byte
	Readmes       []Capture
	Stylesheets   []Capture
	// Advisories is an optional caller-supplied offline advisory catalog for
	// correlating observed versions. It is never bundled, downloaded or
	// queried from an external service.
	Advisories []Advisory
}

// Evidence is one bounded, sanitized observation supporting a component.
type Evidence struct {
	Source       string `json:"source"`
	CaptureIndex int    `json:"capture_index"`
	Detail       string `json:"detail,omitempty"`
}

// VersionCandidate is one passively observed WordPress or component version.
type VersionCandidate struct {
	Version    string `json:"version"`
	Source     string `json:"source"`
	Confidence string `json:"confidence"`
}

// Component is one plugin or theme reference. It is a passive hint, never an
// installation or vulnerability claim.
type Component struct {
	Slug          string     `json:"slug"`
	Name          string     `json:"name,omitempty"`
	Version       string     `json:"version,omitempty"`
	VersionSource string     `json:"version_source,omitempty"`
	Status        string     `json:"status"`
	Confidence    string     `json:"confidence"`
	Ambiguous     bool       `json:"ambiguous,omitempty"`
	Evidence      []Evidence `json:"evidence"`
}

// Signal records which passive WordPress markers were observed.
type Signal struct {
	Kind         string `json:"kind"`
	CaptureIndex int    `json:"capture_index"`
}

// Result is the deterministic output of one Analyze call.
type Result struct {
	WordPressObserved        bool               `json:"wordpress_observed"`
	Signals                  []Signal           `json:"signals"`
	VersionCandidates        []VersionCandidate `json:"version_candidates"`
	Plugins                  []Component        `json:"plugins"`
	Themes                   []Component        `json:"themes"`
	RESTNamespaces           []string           `json:"rest_namespaces"`
	AdvisoryMatches          []AdvisoryMatch    `json:"advisory_matches"`
	AdvisoryChecks           int                `json:"advisory_checks"`
	AdvisoryNotEvaluated     int                `json:"advisory_not_evaluated"`
	AdvisoryMatchesTruncated bool               `json:"advisory_matches_truncated,omitempty"`
	SkippedAdvisories        int                `json:"skipped_advisories,omitempty"`
	HTMLScannedBytes         int                `json:"html_scanned_bytes"`
	HTMLTruncated            bool               `json:"html_truncated,omitempty"`
	RESTResponsesScanned     int                `json:"rest_responses_scanned"`
	UnparsedRESTResponses    int                `json:"unparsed_rest_responses,omitempty"`
	ReadmesScanned           int                `json:"readmes_scanned"`
	StylesheetsScanned       int                `json:"stylesheets_scanned"`
	SkippedCaptures          int                `json:"skipped_captures,omitempty"`
	Truncated                bool               `json:"truncated,omitempty"`
}

var (
	slugPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	versionRE   = regexp.MustCompile(`^\d[0-9A-Za-z._+-]{0,31}$`)
	namespaceRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*(?:/[A-Za-z0-9][A-Za-z0-9._-]*){0,2}$`)

	htmlPluginPathRE = regexp.MustCompile(`(?i)/wp-content/plugins/([a-z0-9][a-z0-9._-]{0,63})(?:[/?#"'\s<>]|$)`)
	htmlThemePathRE  = regexp.MustCompile(`(?i)/wp-content/themes/([a-z0-9][a-z0-9._-]{0,63})(?:[/?#"'\s<>]|$)`)
	urlPathPluginRE  = regexp.MustCompile(`(?i)/wp-content/plugins/([a-z0-9][a-z0-9._-]{0,63})(?:/|$)`)
	urlPathThemeRE   = regexp.MustCompile(`(?i)/wp-content/themes/([a-z0-9][a-z0-9._-]{0,63})(?:/|$)`)
	generatorRE      = regexp.MustCompile(`(?i)content\s*=\s*["']\s*wordpress\s+([0-9][0-9A-Za-z._-]{0,31})\s*["']`)

	coreNamespacePrefixes = map[string]bool{
		"wp":                 true,
		"oembed":             true,
		"wp-site-health":     true,
		"wp-block-editor":    true,
		"wp-block-library":   true,
		"wp-abilities":       true,
		"wp-patterns":        true,
		"wp-block-directory": true,
		"batch":              true,
		"wpe":                true,
	}
)

// NormalizeSlug validates and normalizes a plugin or theme slug using the same
// closed rules as the analyzer. It returns false for traversal or malformed
// slugs.
func NormalizeSlug(raw string) (string, bool) {
	return normalizeSlug(raw)
}

// Analyze inspects the supplied local captures and returns deterministic,
// bounded passive hints. It performs no network or filesystem I/O.
func Analyze(in Input) Result {
	res := Result{
		Signals:           []Signal{},
		VersionCandidates: []VersionCandidate{},
		Plugins:           []Component{},
		Themes:            []Component{},
		RESTNamespaces:    []string{},
		AdvisoryMatches:   []AdvisoryMatch{},
	}
	builder := &resultBuilder{result: &res, plugins: map[string]*Component{}, themes: map[string]*Component{}}

	html := in.HTML
	if len(html) > MaxHTMLBytes {
		html = html[:MaxHTMLBytes]
		res.HTMLTruncated = true
		res.Truncated = true
	}
	res.HTMLScannedBytes = len(html)

	// File captures are processed before page path references so a page with
	// hundreds of asset references cannot crowd out direct readme/stylesheet
	// metadata at the component cap.
	for i, capture := range in.Readmes {
		if i >= MaxReadmes {
			res.Truncated = true
			break
		}
		slug, ok := normalizeSlug(capture.Slug)
		if !ok {
			res.SkippedCaptures++
			continue
		}
		res.ReadmesScanned++
		body := capture.Body
		if len(body) > MaxReadmeBytes {
			body = body[:MaxReadmeBytes]
			res.Truncated = true
		}
		analyzeReadme(builder, slug, body, i)
	}

	for i, capture := range in.Stylesheets {
		if i >= MaxStylesheets {
			res.Truncated = true
			break
		}
		slug, ok := normalizeSlug(capture.Slug)
		if !ok {
			res.SkippedCaptures++
			continue
		}
		res.StylesheetsScanned++
		body := capture.Body
		if len(body) > MaxStylesheetBytes {
			body = body[:MaxStylesheetBytes]
			res.Truncated = true
		}
		analyzeStylesheet(builder, slug, body, i)
	}

	if len(html) > 0 {
		analyzeHTML(builder, html)
	}

	if rawURL := strings.TrimSpace(in.URL); rawURL != "" && len(rawURL) <= MaxURLBytes {
		analyzeURLPath(builder, rawURL)
	}

	for i, raw := range in.RESTResponses {
		if i >= MaxRESTResponses {
			res.Truncated = true
			break
		}
		res.RESTResponsesScanned++
		body := raw
		if len(body) > MaxRESTBytes {
			body = body[:MaxRESTBytes]
			res.Truncated = true
		}
		if !analyzeREST(builder, body, i) {
			res.UnparsedRESTResponses++
		}
	}

	builder.finish()
	analyzeAdvisories(&res, in.Advisories)
	return res
}

type resultBuilder struct {
	result   *Result
	plugins  map[string]*Component
	themes   map[string]*Component
	signals  map[string]bool
	versions map[string]bool
}

func (b *resultBuilder) addSignal(kind string, captureIndex int) {
	if len(b.result.Signals) >= maxSignals || b.signals[kind] {
		return
	}
	if b.signals == nil {
		b.signals = map[string]bool{}
	}
	b.signals[kind] = true
	b.result.Signals = append(b.result.Signals, Signal{Kind: kind, CaptureIndex: captureIndex})
	b.result.WordPressObserved = true
}

func (b *resultBuilder) addVersion(version, source, confidence string) {
	version = strings.TrimSpace(version)
	if !versionRE.MatchString(version) || len(version) > maxVersionBytes {
		return
	}
	if b.versions == nil {
		b.versions = map[string]bool{}
	}
	key := version + "\x00" + source
	if b.versions[key] {
		return
	}
	if len(b.result.VersionCandidates) >= maxVersionCandidates {
		b.result.Truncated = true
		return
	}
	b.versions[key] = true
	b.result.VersionCandidates = append(b.result.VersionCandidates, VersionCandidate{Version: version, Source: source, Confidence: confidence})
}

func (b *resultBuilder) addComponent(kind map[string]*Component, target *[]Component, slug, name, version, versionSource, status, confidence string, ambiguous bool, ev Evidence) {
	if !slugPattern.MatchString(slug) || strings.Contains(slug, "..") {
		return
	}
	comp, exists := kind[slug]
	if !exists {
		if len(*target) >= maxComponents {
			b.result.Truncated = true
			return
		}
		comp = &Component{Slug: slug, Evidence: []Evidence{}}
		kind[slug] = comp
		*target = append(*target, *comp)
	}
	if name != "" && comp.Name == "" {
		comp.Name = sanitizeLabel(name)
	}
	if version != "" && versionRE.MatchString(version) && comp.Version == "" {
		comp.Version = version
		comp.VersionSource = versionSource
	}
	if statusPriority(status) > statusPriority(comp.Status) {
		comp.Status = status
	}
	if confidencePriority(confidence) > confidencePriority(comp.Confidence) {
		comp.Confidence = confidence
	}
	if ambiguous {
		comp.Ambiguous = true
	}
	if len(comp.Evidence) < maxEvidencePerItem {
		duplicate := false
		for _, existing := range comp.Evidence {
			if existing.Source == ev.Source && existing.CaptureIndex == ev.CaptureIndex && existing.Detail == ev.Detail {
				duplicate = true
				break
			}
		}
		if !duplicate {
			comp.Evidence = append(comp.Evidence, ev)
		}
	}
	// Synchronize the slice-backed copy after pointer fields may have changed.
	for i := range *target {
		if (*target)[i].Slug == slug {
			(*target)[i] = *comp
			break
		}
	}
}

func (b *resultBuilder) finish() {
	b.result.VersionCandidates = sortVersions(b.result.VersionCandidates)
	b.result.Plugins = sortComponents(b.result.Plugins)
	b.result.Themes = sortComponents(b.result.Themes)
	b.result.RESTNamespaces = sortStrings(b.result.RESTNamespaces)
	b.result.Signals = sortSignals(b.result.Signals)
}

func statusPriority(s string) int {
	switch s {
	case StatusFileCaptureObserved:
		return 3
	case StatusPageReference:
		return 2
	case StatusRESTCandidate:
		return 1
	default:
		return 0
	}
}

func confidencePriority(s string) int {
	switch s {
	case ConfidenceHigh:
		return 3
	case ConfidenceMedium:
		return 2
	case ConfidenceLow:
		return 1
	default:
		return 0
	}
}

func analyzeHTML(b *resultBuilder, body []byte) {
	text := string(bytes.ToValidUTF8(body, []byte("?")))
	if generatorRE.MatchString(text) {
		b.addSignal(SignalGeneratorMeta, 0)
		for _, m := range generatorRE.FindAllStringSubmatch(text, 4) {
			if len(m) > 1 {
				b.addVersion(m[1], SourceHTMLGenerator, ConfidenceHigh)
			}
		}
	}
	lower := strings.ToLower(text)
	if strings.Contains(lower, "/wp-content/") {
		b.addSignal(SignalWPContentPath, 0)
	}
	if strings.Contains(lower, "/wp-includes/") {
		b.addSignal(SignalWPIncludesPath, 0)
	}
	if strings.Contains(lower, "wp-json") || strings.Contains(lower, "rest_route=") || strings.Contains(lower, "api.w.org") {
		b.addSignal(SignalRESTRoute, 0)
	}
	for _, m := range htmlPluginPathRE.FindAllStringSubmatch(text, maxComponents+1) {
		if len(m) < 2 {
			continue
		}
		slug, ok := normalizeSlug(m[1])
		if !ok {
			continue
		}
		b.addComponent(b.plugins, &b.result.Plugins, slug, "", "", "", StatusPageReference, ConfidenceMedium, false, Evidence{Source: SourceHTMLPluginPath, CaptureIndex: 0})
	}
	for _, m := range htmlThemePathRE.FindAllStringSubmatch(text, maxComponents+1) {
		if len(m) < 2 {
			continue
		}
		slug, ok := normalizeSlug(m[1])
		if !ok {
			continue
		}
		b.addComponent(b.themes, &b.result.Themes, slug, "", "", "", StatusPageReference, ConfidenceMedium, false, Evidence{Source: SourceHTMLThemePath, CaptureIndex: 0})
	}
}

func analyzeURLPath(b *resultBuilder, raw string) {
	u, err := url.Parse(raw)
	if err != nil {
		return
	}
	// Only the path is inspected; query, fragment and userinfo are ignored and
	// never returned.
	path := u.Path
	if path == "" && strings.HasPrefix(raw, "/") {
		if idx := strings.IndexAny(raw, "?#"); idx >= 0 {
			raw = raw[:idx]
		}
		path = raw
	}
	if strings.Contains(strings.ToLower(path), "/wp-content/") {
		b.addSignal(SignalWPContentPath, 0)
	}
	for _, m := range urlPathPluginRE.FindAllStringSubmatch(path, maxComponents+1) {
		if len(m) < 2 {
			continue
		}
		if slug, ok := normalizeSlug(m[1]); ok {
			b.addComponent(b.plugins, &b.result.Plugins, slug, "", "", "", StatusPageReference, ConfidenceMedium, false, Evidence{Source: SourceURLPathReference, CaptureIndex: 0})
		}
	}
	for _, m := range urlPathThemeRE.FindAllStringSubmatch(path, maxComponents+1) {
		if len(m) < 2 {
			continue
		}
		if slug, ok := normalizeSlug(m[1]); ok {
			b.addComponent(b.themes, &b.result.Themes, slug, "", "", "", StatusPageReference, ConfidenceMedium, false, Evidence{Source: SourceURLPathReference, CaptureIndex: 0})
		}
	}
}

type restIndex struct {
	Namespaces []string                   `json:"namespaces"`
	Routes     map[string]json.RawMessage `json:"routes"`
}

func analyzeREST(b *resultBuilder, body []byte, captureIndex int) bool {
	body = bytes.TrimSpace(body)
	if len(body) == 0 || body[0] != '{' {
		return false
	}
	var idx restIndex
	if err := json.Unmarshal(body, &idx); err != nil {
		return false
	}
	if idx.Namespaces == nil && idx.Routes == nil {
		return false
	}
	b.addSignal(SignalRESTNamespaces, captureIndex)
	namespaces := make(map[string]bool)
	addNamespace := func(raw string) {
		ns := normalizeNamespace(raw)
		if ns == "" {
			return
		}
		namespaces[ns] = true
	}
	for _, ns := range idx.Namespaces {
		addNamespace(ns)
	}
	for route := range idx.Routes {
		if !strings.HasPrefix(route, "/") {
			continue
		}
		addNamespace(namespaceFromRoute(route))
	}
	if len(namespaces) == 0 {
		return true
	}
	keys := make([]string, 0, len(namespaces))
	for ns := range namespaces {
		keys = append(keys, ns)
	}
	sort.Strings(keys)
	for _, ns := range keys {
		if len(b.result.RESTNamespaces) < maxRESTNamespaces {
			b.result.RESTNamespaces = append(b.result.RESTNamespaces, ns)
		} else {
			b.result.Truncated = true
		}
		prefix := ns
		if slash := strings.Index(prefix, "/"); slash >= 0 {
			prefix = prefix[:slash]
		}
		prefix = strings.ToLower(prefix)
		if coreNamespacePrefixes[prefix] {
			continue
		}
		slug, ok := normalizeSlug(prefix)
		if !ok {
			continue
		}
		b.addComponent(b.plugins, &b.result.Plugins, slug, "", "", "", StatusRESTCandidate, ConfidenceLow, true, Evidence{Source: SourceRESTNamespace, CaptureIndex: captureIndex, Detail: ns})
	}
	return true
}

// namespaceFromRoute extracts a REST namespace from a route path. Namespaces
// are normally one or two prefix segments, with an optional intermediate
// vendor segment before a version segment (for example vendor/store/v1).
func namespaceFromRoute(route string) string {
	trimmed := strings.Trim(route, "/")
	if trimmed == "" {
		return ""
	}
	parts := strings.Split(trimmed, "/")
	limit := len(parts)
	if limit > 3 {
		limit = 3
	}
	for i := 0; i < limit; i++ {
		if versionSegment(parts[i]) {
			return strings.Join(parts[:i+1], "/")
		}
	}
	if len(parts) >= 2 {
		return parts[0] + "/" + parts[1]
	}
	return parts[0]
}

func versionSegment(s string) bool {
	if len(s) < 2 || len(s) > 12 || (s[0] != 'v' && s[0] != 'V') {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && c != '.' {
			return false
		}
	}
	return true
}

func normalizeNamespace(raw string) string {
	ns := strings.TrimSpace(raw)
	ns = strings.TrimPrefix(ns, "/")
	ns = strings.TrimSuffix(ns, "/")
	if ns == "" || len(ns) > maxNamespaceBytes || strings.Contains(ns, "..") {
		return ""
	}
	// Keep at most three segments; deeper route paths are not namespaces.
	parts := strings.Split(ns, "/")
	if len(parts) > 3 {
		ns = strings.Join(parts[:3], "/")
	}
	if !namespaceRE.MatchString(ns) {
		return ""
	}
	return ns
}

func analyzeReadme(b *resultBuilder, slug string, body []byte, captureIndex int) {
	text := normalizeText(body)
	lines := strings.Split(text, "\n")
	if len(lines) > 4000 {
		lines = lines[:4000]
		b.result.Truncated = true
	}
	name := ""
	hasReadmeHeader := false
	version := ""
	stableTag := ""
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "===") && strings.HasSuffix(trimmed, "===") && len(trimmed) > 6 {
			hasReadmeHeader = true
			if name == "" {
				name = strings.TrimSpace(strings.Trim(trimmed, "="))
			}
			continue
		}
		lower := strings.ToLower(trimmed)
		switch {
		case strings.HasPrefix(lower, "stable tag:"):
			if stableTag == "" {
				stableTag = strings.TrimSpace(trimmed[len("stable tag:"):])
			}
		case strings.HasPrefix(lower, "version:"):
			if version == "" {
				version = strings.TrimSpace(trimmed[len("version:"):])
			}
		}
	}
	hasMetadata := stableTag != "" || version != ""
	if hasReadmeHeader && hasMetadata {
		b.addSignal(SignalPluginReadme, captureIndex)
	}
	chosenVersion := ""
	chosenSource := ""
	if versionRE.MatchString(stableTag) {
		chosenVersion = stableTag
		chosenSource = SourcePluginReadme + ":stable_tag"
	} else if versionRE.MatchString(version) {
		chosenVersion = version
		chosenSource = SourcePluginReadme + ":version"
	}
	if versionRE.MatchString(stableTag) {
		b.addVersion(stableTag, "plugin_readme_stable_tag", ConfidenceHigh)
	}
	if versionRE.MatchString(version) {
		b.addVersion(version, "plugin_readme_version", ConfidenceHigh)
	}
	status := StatusFileCaptureObserved
	confidence := ConfidenceHigh
	// A capture without recognizable WordPress readme metadata is still a
	// caller-supplied filename association, but only a medium-confidence hint.
	if !hasReadmeHeader && !hasMetadata {
		confidence = ConfidenceMedium
	}
	b.addComponent(b.plugins, &b.result.Plugins, slug, name, chosenVersion, chosenSource, status, confidence, false, Evidence{Source: SourcePluginReadme, CaptureIndex: captureIndex})
}

func analyzeStylesheet(b *resultBuilder, slug string, body []byte, captureIndex int) {
	text := normalizeText(body)
	header := text
	if len(header) > 16384 {
		header = header[:16384]
	}
	name := ""
	version := ""
	template := ""
	hasHeader := false
	for _, line := range strings.Split(header, "\n") {
		trimmed := strings.TrimSpace(line)
		trimmed = strings.TrimSuffix(trimmed, "*/")
		trimmed = strings.TrimPrefix(trimmed, "/*")
		trimmed = strings.TrimSpace(trimmed)
		lower := strings.ToLower(trimmed)
		switch {
		case strings.HasPrefix(lower, "theme name:"):
			hasHeader = true
			if name == "" {
				name = strings.TrimSpace(trimmed[len("theme name:"):])
			}
		case strings.HasPrefix(lower, "version:"):
			hasHeader = true
			if version == "" {
				version = strings.TrimSpace(trimmed[len("version:"):])
			}
		case strings.HasPrefix(lower, "template:"):
			hasHeader = true
			if template == "" {
				template = strings.TrimSpace(trimmed[len("template:"):])
			}
		}
	}
	if hasHeader {
		b.addSignal(SignalThemeStylesheet, captureIndex)
	}
	chosenVersion := ""
	chosenSource := ""
	if versionRE.MatchString(version) {
		chosenVersion = version
		chosenSource = SourceThemeStylesheet + ":version"
		b.addVersion(version, "theme_stylesheet_version", ConfidenceHigh)
	}
	b.addComponent(b.themes, &b.result.Themes, slug, name, chosenVersion, chosenSource, StatusFileCaptureObserved, ConfidenceHigh, false, Evidence{Source: SourceThemeStylesheet, CaptureIndex: captureIndex})
	if parent, ok := normalizeSlug(template); ok && parent != slug {
		b.addComponent(b.themes, &b.result.Themes, parent, "", "", "", StatusPageReference, ConfidenceMedium, false, Evidence{Source: SourceStylesheetTemplate, CaptureIndex: captureIndex, Detail: slug})
	}
}

func normalizeSlug(raw string) (string, bool) {
	slug := strings.ToLower(strings.TrimSpace(raw))
	if !slugPattern.MatchString(slug) || strings.Contains(slug, "..") {
		return "", false
	}
	return slug, true
}

func normalizeText(body []byte) string {
	text := string(bytes.ToValidUTF8(body, []byte("?")))
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	return text
}

func sanitizeLabel(raw string) string {
	raw = strings.TrimSpace(raw)
	raw = strings.ToValidUTF8(raw, "?")
	raw = strings.Map(func(r rune) rune {
		if r == utf8.RuneError || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return ' '
		}
		if r == '<' || r == '>' {
			return ' '
		}
		return r
	}, raw)
	raw = strings.Join(strings.Fields(raw), " ")
	if len(raw) > maxLabelBytes {
		raw = strings.TrimSpace(raw[:maxLabelBytes])
	}
	return raw
}

func sortVersions(in []VersionCandidate) []VersionCandidate {
	sort.SliceStable(in, func(i, j int) bool {
		if in[i].Version != in[j].Version {
			return in[i].Version < in[j].Version
		}
		return in[i].Source < in[j].Source
	})
	return in
}

func sortComponents(in []Component) []Component {
	sort.SliceStable(in, func(i, j int) bool { return in[i].Slug < in[j].Slug })
	for i := range in {
		sort.SliceStable(in[i].Evidence, func(a, b int) bool {
			if in[i].Evidence[a].CaptureIndex != in[i].Evidence[b].CaptureIndex {
				return in[i].Evidence[a].CaptureIndex < in[i].Evidence[b].CaptureIndex
			}
			if in[i].Evidence[a].Source != in[i].Evidence[b].Source {
				return in[i].Evidence[a].Source < in[i].Evidence[b].Source
			}
			return in[i].Evidence[a].Detail < in[i].Evidence[b].Detail
		})
	}
	return in
}

func sortStrings(in []string) []string {
	sort.Strings(in)
	return in
}

func sortSignals(in []Signal) []Signal {
	sort.SliceStable(in, func(i, j int) bool {
		if in[i].CaptureIndex != in[j].CaptureIndex {
			return in[i].CaptureIndex < in[j].CaptureIndex
		}
		return in[i].Kind < in[j].Kind
	})
	return in
}
