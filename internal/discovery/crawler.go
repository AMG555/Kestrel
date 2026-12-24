package discovery

import (
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"kestrel/internal/headeranalysis"
	"kestrel/internal/jsanalyze"
	"kestrel/internal/techfingerprint"
)

const (
	defaultMaxPages       = 25
	hardMaxPages          = 200
	defaultMaxDepth       = 2
	hardMaxDepth          = 5
	defaultMaxBodyBytes   = 256 * 1024
	minMaxBodyBytes       = 1024
	hardMaxBodyBytes      = 2 * 1024 * 1024
	defaultRequestTimeout = 10 * time.Second
	hardRequestTimeout    = 60 * time.Second
	defaultMaxDuration    = 60 * time.Second
	hardMaxDuration       = 300 * time.Second

	maxRefsPerPage   = 300
	maxNodesPerRun   = 2000
	maxErrorsStored  = 25
	maxURLRunes      = 2048
	defaultUserAgent = "Kestrel-Discovery/1.0"
)

// Options configures one bounded crawl.
type Options struct {
	// ScopeJSON is the project's scope_json document. It must declare at least
	// one target; an empty or malformed scope is refused.
	ScopeJSON string
	// Seeds are explicit starting URLs. Each seed is validated against the
	// scope and URL safety rules before any request is made.
	Seeds []string
	// AllowPrivate permits loopback/private targets that are explicitly in the
	// project scope (a local lab). Cloud metadata endpoints stay blocked.
	AllowPrivate bool
	// MaxPages bounds HTTP requests per crawl (default 25, max 200).
	MaxPages int
	// MaxDepth bounds link depth from seeds (default 2, max 5).
	MaxDepth int
	// MaxBodyBytes bounds each fetched response body (default 256 KiB, max 2 MiB).
	MaxBodyBytes int
	// RequestTimeout bounds one HTTP request (default 10s, max 60s).
	RequestTimeout time.Duration
	// MaxDuration bounds the whole crawl (default 60s, max 300s).
	MaxDuration time.Duration
	// UserAgent overrides the default crawler User-Agent.
	UserAgent string
	// PassiveFingerprint attaches deterministic, local-only technology hints
	// derived from each fetched response's headers and textual body to the
	// node attributes. It sends no extra requests and stores no raw headers or
	// cookies. Off by default.
	PassiveFingerprint bool
	// ScriptAnalysis attaches bounded, local-only JavaScript capture analysis
	// summaries (candidate endpoint/parameter/source-map counts and redacted
	// secret-candidate indicators, never secret values) to fetched script
	// nodes and page inline-script attributes. It sends no extra requests and
	// never executes the script. Off by default.
	ScriptAnalysis bool
	// HeaderAnalysis attaches a compact, local-only summary of hardening
	// header observations (CSP, HSTS, cookie attributes, CORS) to each fetched
	// response node. Cookie values are never stored. It sends no extra requests
	// and stores no raw headers. Off by default.
	HeaderAnalysis bool
}

type queueItem struct {
	key   string
	u     *url.URL
	kind  string
	depth int
}

type crawler struct {
	ctx                context.Context
	scope              *Scope
	allowPrivate       bool
	maxPages           int
	maxDepth           int
	maxBodyBytes       int
	client             *http.Client
	userAgent          string
	passiveFingerprint bool
	scriptAnalysis     bool
	headerAnalysis     bool

	result    *Result
	nodes     map[string]*Node
	nodeOrder []string
	edges     map[string]*Edge
	edgeOrder []string
	visited   map[string]bool
	queued    map[string]bool
	queue     []queueItem
}

// Crawl runs one bounded, scope-enforced discovery crawl. A fatal input error
// (empty/malformed scope, invalid or out-of-scope seed, missing seeds) returns
// an error before any request is sent; per-request failures are captured in
// Result.Errors so a partial graph is still useful.
func Crawl(ctx context.Context, opts Options) (*Result, error) {
	seeds := dedupeStrings(opts.Seeds)
	if len(seeds) == 0 {
		return nil, fmt.Errorf("at least one seed url is required")
	}
	scope, err := ParseScope(opts.ScopeJSON)
	if err != nil {
		return nil, err
	}
	maxPages := clampOption(opts.MaxPages, defaultMaxPages, 1, hardMaxPages)
	maxDepth := clampOption(opts.MaxDepth, defaultMaxDepth, 0, hardMaxDepth)
	maxBodyBytes := clampOption(opts.MaxBodyBytes, defaultMaxBodyBytes, minMaxBodyBytes, hardMaxBodyBytes)
	requestTimeout := opts.RequestTimeout
	if requestTimeout <= 0 {
		requestTimeout = defaultRequestTimeout
	}
	if requestTimeout > hardRequestTimeout {
		requestTimeout = hardRequestTimeout
	}
	maxDuration := opts.MaxDuration
	if maxDuration <= 0 {
		maxDuration = defaultMaxDuration
	}
	if maxDuration > hardMaxDuration {
		maxDuration = hardMaxDuration
	}
	ua := strings.TrimSpace(opts.UserAgent)
	if ua == "" {
		ua = defaultUserAgent
	}

	// Validate every seed before any network request is made. An explicit
	// out-of-scope or unsafe seed is a fatal input error, not a silent skip.
	seedURLs := make([]*url.URL, 0, len(seeds))
	for _, raw := range seeds {
		u, err := scope.CheckURL(ctx, raw, opts.AllowPrivate)
		if err != nil {
			return nil, fmt.Errorf("seed %q refused: %w", raw, err)
		}
		cleaned, err := url.Parse(canonicalURL(u))
		if err != nil {
			return nil, fmt.Errorf("seed %q is not a valid url: %w", raw, err)
		}
		seedURLs = append(seedURLs, cleaned)
	}

	crawlCtx := ctx
	var cancel context.CancelFunc
	if maxDuration > 0 {
		crawlCtx, cancel = context.WithTimeout(ctx, maxDuration)
		defer cancel()
	}
	transport := newCrawlTransport(scope, opts.AllowPrivate)
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport,
		Timeout:   requestTimeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	result := &Result{
		Seeds:          append([]string(nil), seeds...),
		StartedAt:      time.Now().UTC(),
		MaxPages:       maxPages,
		MaxDepth:       maxDepth,
		MaxBodyBytes:   maxBodyBytes,
		TimeoutSeconds: int(requestTimeout / time.Second),
		MaxDuration:    int(maxDuration / time.Second),
		AllowPrivate:   opts.AllowPrivate,
	}
	c := &crawler{
		ctx:                crawlCtx,
		scope:              scope,
		allowPrivate:       opts.AllowPrivate,
		maxPages:           maxPages,
		maxDepth:           maxDepth,
		maxBodyBytes:       maxBodyBytes,
		client:             client,
		userAgent:          ua,
		passiveFingerprint: opts.PassiveFingerprint,
		scriptAnalysis:     opts.ScriptAnalysis,
		headerAnalysis:     opts.HeaderAnalysis,
		result:             result,
		nodes:              make(map[string]*Node),
		edges:              make(map[string]*Edge),
		visited:            make(map[string]bool),
		queued:             make(map[string]bool),
	}

	seedOrigins := make(map[string]bool)
	for _, seedURL := range seedURLs {
		kind := KindPage
		lowerPath := strings.ToLower(seedURL.Path)
		switch {
		case lowerPath == "/robots.txt":
			kind = KindRobots
		case strings.HasSuffix(lowerPath, "sitemap.xml") || strings.HasSuffix(lowerPath, "sitemap_index.xml"):
			kind = KindSitemap
		case isScriptPath(lowerPath):
			kind = KindScript
		}
		node, ok := c.addURLNode(seedURL, kind, 0, "seed")
		if !ok {
			continue
		}
		c.enqueue(mustParseURL(node.URL), kind, 0)
		origin := seedURL.Scheme + "://" + seedURL.Host
		seedOrigins[origin] = true
	}
	// robots.txt and sitemap.xml are standard origin-level discovery entries.
	// They are only added when they pass the same scope and URL-safety checks.
	for _, origin := range sortedKeys(seedOrigins) {
		for _, probe := range []struct {
			path string
			kind string
		}{
			{"/robots.txt", KindRobots},
			{"/sitemap.xml", KindSitemap},
		} {
			raw := origin + probe.path
			u, err := c.scope.CheckURL(c.ctx, raw, c.allowPrivate)
			if err != nil {
				continue
			}
			canonical := canonicalURL(u)
			if node, ok := c.addURLNode(mustParseURL(canonical), probe.kind, 0, "seed"); ok {
				c.enqueue(mustParseURL(node.URL), probe.kind, 0)
			}
		}
	}

	c.runQueue()
	return c.finish(), nil
}

func clampOption(v, def, minVal, maxVal int) int {
	if v <= 0 {
		return def
	}
	if v < minVal {
		return minVal
	}
	if v > maxVal {
		return maxVal
	}
	return v
}

func (c *crawler) runQueue() {
	for idx := 0; idx < len(c.queue); idx++ {
		if c.ctx.Err() != nil {
			c.recordError(fmt.Errorf("crawl interrupted: %w", c.ctx.Err()))
			c.result.Truncated = true
			break
		}
		if c.result.PagesFetched >= c.maxPages {
			c.result.SkippedPageLimit += len(c.queue) - idx
			c.result.Truncated = true
			break
		}
		item := c.queue[idx]
		if c.visited[item.key] {
			continue
		}
		c.visited[item.key] = true
		reqURL, err := url.Parse(item.u.String())
		if err != nil {
			c.recordError(fmt.Errorf("invalid queued url %q: %w", item.u.String(), err))
			continue
		}
		checked, err := c.scope.CheckURL(c.ctx, reqURL.String(), c.allowPrivate)
		if err != nil {
			c.recordSkipped(err)
			continue
		}
		reqURL, _ = url.Parse(canonicalURL(checked))
		node := c.nodes[item.key]
		if node == nil {
			if node, _ = c.addURLNode(reqURL, item.kind, item.depth, "seed"); node == nil {
				continue
			}
		}

		c.result.PagesFetched++
		req, err := http.NewRequestWithContext(c.ctx, http.MethodGet, reqURL.String(), http.NoBody)
		if err != nil {
			c.recordError(fmt.Errorf("build request for %s: %w", reqURL.String(), err))
			continue
		}
		req.Header.Set("User-Agent", c.userAgent)
		req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,application/json;q=0.8,*/*;q=0.5")

		resp, err := c.client.Do(req)
		if err != nil {
			c.recordError(fmt.Errorf("fetch %s: %w", reqURL.String(), err))
			if c.ctx.Err() != nil {
				c.result.Truncated = true
				break
			}
			continue
		}
		body, bodyTruncated, readErr := readLimitedBody(resp.Body, c.maxBodyBytes)
		_ = resp.Body.Close()
		if readErr != nil {
			c.recordError(fmt.Errorf("read %s: %w", reqURL.String(), readErr))
			if len(body) == 0 {
				continue
			}
		}
		if bodyTruncated {
			c.result.Truncated = true
		}
		contentType := strings.TrimSpace(resp.Header.Get("Content-Type"))
		if len(contentType) > 200 {
			contentType = contentType[:200]
		}
		mediaType := ""
		if parsed, _, parseErr := mime.ParseMediaType(contentType); parseErr == nil {
			mediaType = strings.ToLower(parsed)
		}

		node.StatusCode = resp.StatusCode
		node.ContentType = contentType

		if c.passiveFingerprint {
			var fpBody []byte
			if shouldFingerprintBody(mediaType, item.kind, body) {
				fpBody = body
			}
			fp := techfingerprint.Analyze(techfingerprint.Input{
				URL:     reqURL.String(),
				Headers: map[string][]string(resp.Header),
				Body:    fpBody,
			})
			if len(fp.Detections) > 0 {
				c.mergeAttributes(node, map[string]interface{}{"technologies": fp.Detections})
			}
		}

		if c.headerAnalysis {
			ha := headeranalysis.Analyze(headeranalysis.Input{
				URL:     reqURL.String(),
				Headers: map[string][]string(resp.Header),
			})
			summary := headeranalysis.Summarize(ha)
			if summary.LeadCount > 0 || summary.CookieCount > 0 {
				c.mergeAttributes(node, map[string]interface{}{"header_analysis": summary})
			}
		}

		// A redirect is recorded as an edge and enqueued as a new URL at the
		// same depth, so every hop is bounded and the redirect target passes
		// the same scope/safety validation as any other URL.
		if resp.StatusCode >= 300 && resp.StatusCode < 400 && resp.StatusCode != http.StatusNotModified {
			if location := strings.TrimSpace(resp.Header.Get("Location")); location != "" {
				c.addRef(node.NodeKey, reqURL, location, KindPage, EdgeRedirect, "", "redirect", item.depth, true)
			}
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			continue
		}

		kind := classifyFetchedKind(item.kind, reqURL.Path, mediaType, body)
		node.Kind = kind

		switch kind {
		case KindRobots:
			sitemaps, disallow, allow := parseRobotsTxt(body)
			attrs := map[string]interface{}{}
			if len(sitemaps) > 0 {
				attrs["sitemaps"] = sitemaps
			}
			if len(disallow) > 0 {
				attrs["disallow"] = disallow
			}
			if len(allow) > 0 {
				attrs["allow"] = allow
			}
			c.mergeAttributes(node, attrs)
			for _, sitemapURL := range sitemaps {
				c.addRef(node.NodeKey, reqURL, sitemapURL, KindSitemap, EdgeRobotsSitemap, "", "robots", item.depth, true)
			}
		case KindSitemap:
			urls, sitemaps, truncated, err := extractSitemap(body)
			if err != nil {
				c.recordError(fmt.Errorf("parse sitemap %s: %w", reqURL.String(), err))
			}
			if truncated {
				c.result.Truncated = true
			}
			if len(urls) > 0 || len(sitemaps) > 0 {
				c.mergeAttributes(node, map[string]interface{}{
					"url_count":     len(urls),
					"sitemap_count": len(sitemaps),
				})
			}
			for _, childSitemap := range sitemaps {
				c.addRef(node.NodeKey, reqURL, childSitemap, KindSitemap, EdgeSitemap, "", "sitemap", item.depth, true)
			}
			for _, pageURL := range urls {
				c.addRef(node.NodeKey, reqURL, pageURL, KindPage, EdgeSitemap, "", "sitemap", item.depth+1, true)
			}
		case KindPage:
			ex, err := extractHTML(body)
			if err != nil {
				c.recordError(fmt.Errorf("parse html %s: %w", reqURL.String(), err))
				break
			}
			node.Title = ex.Title
			docBase := reqURL
			if ex.BaseHref != "" {
				if resolved, ok := resolveReference(reqURL, ex.BaseHref); ok {
					docBase = resolved
				}
			}
			refs := ex.Refs
			if len(refs) > maxRefsPerPage {
				refs = refs[:maxRefsPerPage]
				c.result.Truncated = true
			}
			for _, ref := range refs {
				c.addRef(node.NodeKey, docBase, ref.RawURL, ref.Kind, ref.EdgeKind, ref.Label, ref.EdgeKind, item.depth+1, ref.Fetch)
			}
			for _, form := range ex.Forms {
				c.addForm(node.NodeKey, docBase, form, item.depth+1)
			}
			var inlineAnalysis []jsanalyze.Summary
			for _, script := range ex.InlineScripts {
				c.addScriptRefs(node.NodeKey, docBase, script, EdgeInlineScript, "inline_script", item.depth+1)
				if c.scriptAnalysis {
					analysis := jsanalyze.Analyze(jsanalyze.Input{Body: []byte(script)})
					if analysis.Truncated || analysis.ScriptTruncated {
						c.result.Truncated = true
					}
					inlineAnalysis = append(inlineAnalysis, analysis.Summary())
				}
			}
			if c.scriptAnalysis && len(inlineAnalysis) > 0 {
				c.mergeAttributes(node, map[string]interface{}{
					"inline_javascript_analysis": jsanalyze.MergeSummaries(inlineAnalysis...),
				})
			}
		case KindScript:
			if c.scriptAnalysis {
				analysis := jsanalyze.Analyze(jsanalyze.Input{Body: body})
				if analysis.Truncated || analysis.ScriptTruncated {
					c.result.Truncated = true
				}
				c.mergeAttributes(node, map[string]interface{}{
					"javascript_analysis": analysis.Summary(),
				})
			}
			c.addScriptRefs(node.NodeKey, reqURL, string(body), EdgeScriptEndpoint, "script", item.depth+1)
		case KindAPISpec:
			info, err := extractAPISpec(body)
			if err != nil {
				c.recordError(fmt.Errorf("parse api spec %s: %w", reqURL.String(), err))
				break
			}
			attrs := map[string]interface{}{}
			if info.Title != "" {
				attrs["title"] = info.Title
			}
			if info.Version != "" {
				attrs["version"] = info.Version
			}
			if len(info.BaseURLs) > 0 {
				attrs["base_urls"] = info.BaseURLs
			}
			if len(info.Endpoints) > 0 {
				attrs["endpoint_count"] = len(info.Endpoints)
			}
			c.mergeAttributes(node, attrs)
			if info.Truncated {
				c.result.Truncated = true
			}
			baseURL := reqURL
			if len(info.BaseURLs) > 0 {
				if parsed, parseErr := url.Parse(info.BaseURLs[0]); parseErr == nil && parsed.Host != "" {
					baseURL = parsed
				}
			}
			for _, endpoint := range info.Endpoints {
				rawEndpoint := strings.TrimRight(baseURL.String(), "/") + endpoint.Path
				endpointNode := c.addEndpointRef(node.NodeKey, baseURL, rawEndpoint, endpoint.Method, EdgeSpecEndpoint, "api_spec", item.depth+1)
				if endpointNode != nil {
					c.mergeAttributes(endpointNode, map[string]interface{}{
						"source":    "api_spec",
						"spec_path": endpoint.Path,
					})
				}
			}
		default:
			// Non-HTML endpoints are recorded with status/content-type; their
			// bodies are not interpreted further.
		}
	}
}

func (c *crawler) addScriptRefs(fromKey string, base *url.URL, script, edgeKind, discoveredFrom string, depth int) {
	refs := extractScriptRefs([]byte(script))
	for _, rawURL := range refs.URLs {
		kind := KindEndpoint
		fetch := false
		if resolved, ok := resolveReference(base, rawURL); ok {
			if isStaticAssetPath(resolved.Path) {
				kind = KindAsset
			} else if isScriptPath(resolved.Path) {
				kind = KindScript
			}
		}
		node := c.addRef(fromKey, base, rawURL, kind, edgeKind, "", discoveredFrom, depth, fetch)
		if node != nil {
			c.mergeAttributes(node, map[string]interface{}{"source": discoveredFrom})
		}
	}
	for _, rawPath := range refs.Paths {
		node := c.addRef(fromKey, base, rawPath, KindEndpoint, edgeKind, "", discoveredFrom, depth, false)
		if node != nil {
			c.mergeAttributes(node, map[string]interface{}{"source": discoveredFrom})
		}
	}
}

func (c *crawler) addForm(fromKey string, base *url.URL, form extractedForm, depth int) {
	action := form.Action
	if strings.TrimSpace(action) == "" {
		action = base.String()
	}
	resolved, ok := resolveReference(base, action)
	if !ok {
		return
	}
	checked, err := c.scope.CheckURL(c.ctx, resolved.String(), c.allowPrivate)
	if err != nil {
		c.recordSkipped(err)
		return
	}
	canonical := canonicalURL(checked)
	fieldNames := make([]string, 0, len(form.Inputs))
	for _, input := range form.Inputs {
		fieldNames = append(fieldNames, input.Name)
	}
	method := normalizedMethod(form.Method)
	key := FormNodeKey(method, canonical, fieldNames)
	node, exists := c.nodes[key]
	if !exists {
		if len(c.nodes) >= maxNodesPerRun {
			c.result.Truncated = true
			return
		}
		attrs := map[string]interface{}{
			"method":      method,
			"action":      canonical,
			"field_count": len(form.Inputs),
		}
		if form.Enctype != "" {
			attrs["enctype"] = form.Enctype
		}
		if len(form.Inputs) > 0 {
			attrs["inputs"] = form.Inputs
		}
		node = &Node{
			NodeKey:        key,
			Kind:           KindForm,
			URL:            canonical,
			Host:           strings.ToLower(checked.Hostname()),
			Method:         method,
			Depth:          depth,
			DiscoveredFrom: "form",
			Attributes:     attrs,
		}
		c.nodes[key] = node
		c.nodeOrder = append(c.nodeOrder, key)
	} else if depth < node.Depth {
		node.Depth = depth
	}
	c.addEdge(fromKey, key, EdgeForm, "")
}

// addEndpointRef records a discovered endpoint operation without fetching it.
// The method is part of the node key so multiple methods on one path stay
// separate nodes.
func (c *crawler) addEndpointRef(fromKey string, base *url.URL, raw, method, edgeKind, discoveredFrom string, depth int) *Node {
	resolved, ok := resolveReference(base, raw)
	if !ok {
		return nil
	}
	checked, err := c.scope.CheckURL(c.ctx, resolved.String(), c.allowPrivate)
	if err != nil {
		c.recordSkipped(err)
		return nil
	}
	canonical := canonicalURL(checked)
	if utf8.RuneCountInString(canonical) > maxURLRunes {
		c.result.Truncated = true
		return nil
	}
	node, ok := c.addURLNodeWithMethod(mustParseURL(canonical), KindEndpoint, method, depth, discoveredFrom)
	if !ok {
		return nil
	}
	if fromKey != "" && fromKey != node.NodeKey {
		c.addEdge(fromKey, node.NodeKey, edgeKind, "")
	}
	return node
}

// addRef resolves raw against base, validates it against the scope/safety
// rules, inserts or updates its URL node, adds the edge from fromKey and
// optionally queues a fetchable document.
func (c *crawler) addRef(fromKey string, base *url.URL, raw, kind, edgeKind, label, discoveredFrom string, depth int, fetch bool) *Node {
	resolved, ok := resolveReference(base, raw)
	if !ok {
		return nil
	}
	if kind == "" {
		kind = KindPage
	}
	if kind == KindPage {
		lowerPath := strings.ToLower(resolved.Path)
		if isStaticAssetPath(lowerPath) {
			kind = KindAsset
			fetch = false
		} else if isScriptPath(lowerPath) {
			kind = KindScript
			fetch = false
		}
	}
	checked, err := c.scope.CheckURL(c.ctx, resolved.String(), c.allowPrivate)
	if err != nil {
		c.recordSkipped(err)
		return nil
	}
	canonical := canonicalURL(checked)
	if utf8.RuneCountInString(canonical) > maxURLRunes {
		c.result.Truncated = true
		return nil
	}
	node, ok := c.addURLNode(mustParseURL(canonical), kind, depth, discoveredFrom)
	if !ok {
		return nil
	}
	if fromKey != "" && fromKey != node.NodeKey {
		c.addEdge(fromKey, node.NodeKey, edgeKind, label)
	}
	// A URL first seen as an asset (for example a preload link) can later be
	// reached through a <script src>. Enqueue based on this observation's kind
	// so the script body is still fetched; the fetch classifies the node.
	if fetch && kind != KindAsset {
		c.enqueue(mustParseURL(node.URL), kind, depth)
	}
	return node
}

func (c *crawler) addURLNode(u *url.URL, kind string, depth int, discoveredFrom string) (*Node, bool) {
	return c.addURLNodeWithMethod(u, kind, "", depth, discoveredFrom)
}

func (c *crawler) addURLNodeWithMethod(u *url.URL, kind, method string, depth int, discoveredFrom string) (*Node, bool) {
	canonical := canonicalURL(u)
	if kind == "" {
		kind = KindPage
	}
	key := URLNodeKey(canonical)
	method = strings.ToUpper(strings.TrimSpace(method))
	if kind == KindEndpoint {
		key = EndpointNodeKey(method, canonical)
	}
	if node, exists := c.nodes[key]; exists {
		if depth < node.Depth {
			node.Depth = depth
		}
		if node.DiscoveredFrom == "" && discoveredFrom != "" {
			node.DiscoveredFrom = discoveredFrom
		}
		if node.Method == "" && method != "" {
			node.Method = method
		}
		return node, true
	}
	if len(c.nodes) >= maxNodesPerRun {
		c.result.Truncated = true
		return nil, false
	}
	node := &Node{
		NodeKey:        key,
		Kind:           kind,
		URL:            canonical,
		Host:           strings.ToLower(u.Hostname()),
		Method:         method,
		Depth:          depth,
		DiscoveredFrom: discoveredFrom,
	}
	c.nodes[key] = node
	c.nodeOrder = append(c.nodeOrder, key)
	return node, true
}

func (c *crawler) enqueue(u *url.URL, kind string, depth int) {
	if u == nil {
		return
	}
	key := URLNodeKey(canonicalURL(u))
	if c.visited[key] || c.queued[key] {
		return
	}
	if depth > c.maxDepth {
		c.result.SkippedDepth++
		c.result.Truncated = true
		return
	}
	c.queued[key] = true
	c.queue = append(c.queue, queueItem{key: key, u: u, kind: kind, depth: depth})
}

func (c *crawler) addEdge(fromKey, toKey, kind, label string) {
	if fromKey == "" || toKey == "" || fromKey == toKey || kind == "" {
		return
	}
	key := fromKey + "\x00" + toKey + "\x00" + kind
	if _, exists := c.edges[key]; exists {
		return
	}
	edge := &Edge{
		FromKey: fromKey,
		ToKey:   toKey,
		Kind:    kind,
		Label:   truncateRunes(collapseWhitespace(label), maxLabelRunes),
	}
	c.edges[key] = edge
	c.edgeOrder = append(c.edgeOrder, key)
}

func (c *crawler) mergeAttributes(node *Node, attrs map[string]interface{}) {
	if node == nil || len(attrs) == 0 {
		return
	}
	if node.Attributes == nil {
		node.Attributes = make(map[string]interface{})
	}
	for k, v := range attrs {
		if v == nil {
			continue
		}
		if list, ok := v.([]string); ok && len(list) == 0 {
			continue
		}
		node.Attributes[k] = v
	}
}

func (c *crawler) recordSkipped(err error) {
	switch {
	case errors.Is(err, ErrUnsafeTarget):
		c.result.SkippedUnsafe++
	case errors.Is(err, ErrOutOfScope):
		c.result.SkippedOutOfScope++
	default:
		c.result.SkippedOutOfScope++
	}
}

func (c *crawler) recordError(err error) {
	if err == nil {
		return
	}
	c.result.ErrorCount++
	if len(c.result.Errors) < maxErrorsStored {
		c.result.Errors = append(c.result.Errors, truncateRunes(err.Error(), 300))
	}
}

func (c *crawler) finish() *Result {
	c.result.FinishedAt = time.Now().UTC()
	c.result.Nodes = make([]*Node, 0, len(c.nodeOrder))
	for _, key := range c.nodeOrder {
		if node := c.nodes[key]; node != nil {
			c.result.Nodes = append(c.result.Nodes, node)
		}
	}
	c.result.Edges = make([]*Edge, 0, len(c.edgeOrder))
	for _, key := range c.edgeOrder {
		if edge := c.edges[key]; edge != nil {
			c.result.Edges = append(c.result.Edges, edge)
		}
	}
	if c.result.SkippedDepth > 0 || c.result.SkippedPageLimit > 0 {
		c.result.Truncated = true
	}
	return c.result
}

func newCrawlTransport(scope *Scope, allowPrivate bool) *http.Transport {
	var tr *http.Transport
	if base, ok := http.DefaultTransport.(*http.Transport); ok {
		tr = base.Clone()
	} else {
		tr = &http.Transport{}
	}
	// Never honor environment proxies for a scoped crawl: the proxy could
	// bypass the destination checks below.
	tr.Proxy = nil
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		host = strings.ToLower(strings.Trim(host, "[]"))
		ips, err := resolveHostIPs(ctx, host)
		if err != nil {
			return nil, err
		}
		if err := scope.CheckResolvedHost(host, ips, allowPrivate); err != nil {
			return nil, err
		}
		// Dial the validated IP directly to prevent a DNS rebinding between
		// the request-level check and the socket connect.
		target := net.JoinHostPort(ips[0].String(), port)
		return dialer.DialContext(ctx, network, target)
	}
	return tr
}

func resolveHostIPs(ctx context.Context, host string) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("resolve host %q: %w", host, err)
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("host %q did not resolve to any address", host)
	}
	out := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, a.IP)
	}
	return out, nil
}

func readLimitedBody(r io.Reader, limit int) (body []byte, truncated bool, err error) {
	if limit <= 0 {
		limit = defaultMaxBodyBytes
	}
	body, err = io.ReadAll(io.LimitReader(r, int64(limit)+1))
	if len(body) > limit {
		return body[:limit], true, err
	}
	return body, false, err
}

func shouldFingerprintBody(mediaType, requestedKind string, body []byte) bool {
	if strings.HasPrefix(mediaType, "text/") {
		return true
	}
	switch mediaType {
	case "application/xhtml+xml", "application/xml", "application/json",
		"application/javascript", "application/x-javascript", "application/ecmascript",
		"application/ld+json":
		return true
	}
	if mediaType == "" && (looksLikeHTML(body) || requestedKind == KindScript) {
		return true
	}
	return false
}

func classifyFetchedKind(requestedKind, rawPath, mediaType string, body []byte) string {
	switch requestedKind {
	case KindRobots:
		return KindRobots
	case KindSitemap:
		return KindSitemap
	case KindScript:
		return KindScript
	}
	if mediaType == "text/html" || mediaType == "application/xhtml+xml" || looksLikeHTML(body) {
		return KindPage
	}
	if info, ok := parseAPISpecIfPresent(body); ok && info != nil {
		return KindAPISpec
	}
	if isScriptPath(rawPath) || strings.Contains(mediaType, "javascript") || strings.Contains(mediaType, "ecmascript") {
		return KindScript
	}
	if isStaticAssetPath(rawPath) && !strings.Contains(mediaType, "json") && !strings.Contains(mediaType, "xml") {
		return KindAsset
	}
	return KindEndpoint
}

func resolveReference(base *url.URL, raw string) (*url.URL, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.HasPrefix(raw, "#") {
		return nil, false
	}
	if base == nil {
		return nil, false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, false
	}
	if u.Scheme != "" {
		scheme := strings.ToLower(u.Scheme)
		if scheme != "http" && scheme != "https" {
			return nil, false
		}
		u.Scheme = scheme
		return u, true
	}
	resolved := base.ResolveReference(u)
	scheme := strings.ToLower(resolved.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, false
	}
	resolved.Scheme = scheme
	return resolved, true
}

func mustParseURL(raw string) *url.URL {
	u, err := url.Parse(raw)
	if err != nil {
		return &url.URL{}
	}
	return u
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	// Small deterministic insertion sort avoids importing sort twice in callers
	// and keeps seed-origin probe order stable.
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}
