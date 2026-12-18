// Package discovery implements a bounded, scope-enforced surface crawler and
// exploration graph for a project.
//
// The crawler starts from explicit seed URLs, fetches only same-scope http(s)
// targets allowed by the project's scope_json allowlist, and extracts links,
// forms, scripts, assets, robots.txt/sitemap entries and API endpoint
// declarations into a normalized node/edge graph. It never submits forms and
// never follows non-GET requests; every URL is validated before a request is
// sent (scheme, scope, IMDS and private-address policy), and each crawl is
// bounded by page/depth/body/time limits.
//
// Graph rows are persisted per project by internal/database and exposed through
// the opt-in discovery MCP tools (discovery.enabled). Everything the graph
// records is machine-observed discovery metadata: a discovered endpoint or form
// is a surface reference, not proof that it was tested or exploitable.
package discovery

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"sort"
	"strings"
	"time"
)

// Node kinds. A node kind is a stable label for what a discovered surface item
// represents; it can be refined when the URL is fetched (for example a link
// first queued as a page may resolve to JSON and become an endpoint).
const (
	KindPage     = "page"
	KindEndpoint = "endpoint"
	KindForm     = "form"
	KindScript   = "script"
	KindAsset    = "asset"
	KindRobots   = "robots"
	KindSitemap  = "sitemap"
	KindAPISpec  = "api_spec"
)

// Edge kinds describe the relationship that led from one node to another.
const (
	EdgeLink           = "link"
	EdgeForm           = "form"
	EdgeScript         = "script"
	EdgeAsset          = "asset"
	EdgeIframe         = "iframe"
	EdgeSitemap        = "sitemap"
	EdgeRobotsSitemap  = "robots_sitemap"
	EdgeRedirect       = "redirect"
	EdgeSpecEndpoint   = "spec_endpoint"
	EdgeInlineScript   = "inline_script"
	EdgeScriptEndpoint = "script_endpoint"
)

// Node is one discovered surface item in the project exploration graph.
type Node struct {
	ID             string                 `json:"id,omitempty"`
	ProjectID      string                 `json:"project_id,omitempty"`
	NodeKey        string                 `json:"node_key"`
	Kind           string                 `json:"kind"`
	URL            string                 `json:"url"`
	Host           string                 `json:"host,omitempty"`
	Method         string                 `json:"method,omitempty"`
	StatusCode     int                    `json:"status_code,omitempty"`
	ContentType    string                 `json:"content_type,omitempty"`
	Title          string                 `json:"title,omitempty"`
	Depth          int                    `json:"depth"`
	DiscoveredFrom string                 `json:"discovered_from,omitempty"`
	Attributes     map[string]interface{} `json:"attributes,omitempty"`
	FirstRunID     string                 `json:"first_run_id,omitempty"`
	LastRunID      string                 `json:"last_run_id,omitempty"`
	CreatedAt      time.Time              `json:"created_at,omitempty"`
	UpdatedAt      time.Time              `json:"updated_at,omitempty"`
}

// Edge is one directed relationship between two nodes in the graph. In-memory
// crawl results populate FromKey/ToKey; persisted edges carry node IDs and keys
// are resolved when a crawl is saved.
type Edge struct {
	ID         string    `json:"id,omitempty"`
	ProjectID  string    `json:"project_id,omitempty"`
	FromNodeID string    `json:"from_node_id,omitempty"`
	ToNodeID   string    `json:"to_node_id,omitempty"`
	FromKey    string    `json:"from_key,omitempty"`
	ToKey      string    `json:"to_key,omitempty"`
	Kind       string    `json:"kind"`
	Label      string    `json:"label,omitempty"`
	CreatedAt  time.Time `json:"created_at,omitempty"`
	UpdatedAt  time.Time `json:"updated_at,omitempty"`
}

// Run is one persisted crawl execution. It records the bounded parameters,
// observed counts and truncation/error notes for audit; nodes and edges are
// upserted into the project graph and keep their first/last run ids.
type Run struct {
	ID                 string    `json:"id"`
	ProjectID          string    `json:"project_id,omitempty"`
	ConversationID     string    `json:"conversation_id,omitempty"`
	Seeds              []string  `json:"seeds"`
	StartedAt          time.Time `json:"started_at"`
	FinishedAt         time.Time `json:"finished_at"`
	PagesFetched       int       `json:"pages_fetched"`
	NodesSeen          int       `json:"nodes_seen"`
	EdgesSeen          int       `json:"edges_seen"`
	SkippedOutOfScope  int       `json:"skipped_out_of_scope"`
	SkippedUnsafe      int       `json:"skipped_unsafe"`
	SkippedDepth       int       `json:"skipped_depth"`
	SkippedPageLimit   int       `json:"skipped_page_limit"`
	ErrorCount         int       `json:"error_count,omitempty"`
	Errors             []string  `json:"errors,omitempty"`
	Truncated          bool      `json:"truncated,omitempty"`
	MaxPages           int       `json:"max_pages"`
	MaxDepth           int       `json:"max_depth"`
	MaxBodyBytes       int       `json:"max_body_bytes"`
	TimeoutSeconds     int       `json:"timeout_seconds"`
	MaxDurationSeconds int       `json:"max_duration_seconds"`
	AllowPrivate       bool      `json:"allow_private,omitempty"`
}

// Result is the in-memory output of one Crawl call before it is persisted.
type Result struct {
	Seeds             []string  `json:"seeds"`
	StartedAt         time.Time `json:"started_at"`
	FinishedAt        time.Time `json:"finished_at"`
	PagesFetched      int       `json:"pages_fetched"`
	Nodes             []*Node   `json:"nodes"`
	Edges             []*Edge   `json:"edges"`
	SkippedOutOfScope int       `json:"skipped_out_of_scope"`
	SkippedUnsafe     int       `json:"skipped_unsafe"`
	SkippedDepth      int       `json:"skipped_depth"`
	SkippedPageLimit  int       `json:"skipped_page_limit"`
	ErrorCount        int       `json:"error_count,omitempty"`
	Errors            []string  `json:"errors,omitempty"`
	Truncated         bool      `json:"truncated,omitempty"`
	MaxPages          int       `json:"max_pages"`
	MaxDepth          int       `json:"max_depth"`
	MaxBodyBytes      int       `json:"max_body_bytes"`
	TimeoutSeconds    int       `json:"timeout_seconds"`
	MaxDuration       int       `json:"max_duration_seconds"`
	AllowPrivate      bool      `json:"allow_private,omitempty"`
}

// NodeFilter narrows a persisted graph listing. Empty fields match everything.
type NodeFilter struct {
	Kind   string `json:"kind,omitempty"`
	Host   string `json:"host,omitempty"`
	Query  string `json:"query,omitempty"`
	Method string `json:"method,omitempty"`
}

// Graph is the persisted project graph view returned by get_surface_graph.
type Graph struct {
	ProjectID string  `json:"project_id"`
	Nodes     []*Node `json:"nodes"`
	Edges     []*Edge `json:"edges"`
	NodeCount int     `json:"node_count"`
	EdgeCount int     `json:"edge_count"`
	Truncated bool    `json:"truncated,omitempty"`
	LatestRun *Run    `json:"latest_run,omitempty"`
}

// URLNodeKey returns the stable node key for a URL-backed node. The kind is
// stored on the node separately so a URL first seen as an asset or queued page
// and later fetched as another kind updates one row instead of duplicating it.
func URLNodeKey(canonicalURL string) string {
	return "url:" + canonicalURL
}

// EndpointNodeKey returns the stable node key for a discovered endpoint. The
// HTTP method is part of the key so an API specification declaring GET and POST
// on the same path yields two operation nodes instead of one node whose method
// is overwritten. An empty method (a path lifted from script text with no
// declared verb) is stored as ANY.
func EndpointNodeKey(method, canonicalURL string) string {
	m := strings.ToUpper(strings.TrimSpace(method))
	if m == "" {
		m = "ANY"
	}
	return "endpoint:" + m + " " + canonicalURL
}

// FormNodeKey returns a stable key for a form operation. Forms with the same
// action URL and method but different field sets remain separate nodes.
func FormNodeKey(method, canonicalURL string, fieldNames []string) string {
	method = strings.ToUpper(strings.TrimSpace(method))
	if method == "" {
		method = "GET"
	}
	names := append([]string(nil), fieldNames...)
	sort.Strings(names)
	sum := sha256.Sum256([]byte(method + " " + canonicalURL + " " + strings.Join(names, "\x00")))
	return "form:" + method + " " + canonicalURL + " " + hex.EncodeToString(sum[:6])
}

// dedupeStrings returns strings in first-seen order with empty/duplicate values
// dropped.
func dedupeStrings(values []string) []string {
	seen := make(map[string]bool, len(values))
	out := make([]string, 0, len(values))
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

// canonicalURL returns a normalized absolute http(s) URL string with fragment
// removed, lower-case scheme/host, default ports dropped and an empty path
// represented as "/".
func canonicalURL(u *url.URL) string {
	if u == nil {
		return ""
	}
	c := *u
	c.Scheme = strings.ToLower(c.Scheme)
	c.Fragment = ""
	c.RawFragment = ""
	host := strings.ToLower(c.Hostname())
	port := c.Port()
	if port == "" || (c.Scheme == "http" && port == "80") || (c.Scheme == "https" && port == "443") {
		if strings.Contains(host, ":") {
			c.Host = "[" + host + "]"
		} else {
			c.Host = host
		}
	} else {
		c.Host = strings.ToLower(c.Host)
	}
	if c.Path == "" {
		c.Path = "/"
	}
	return c.String()
}

func normalizedMethod(raw string) string {
	m := strings.ToUpper(strings.TrimSpace(raw))
	if m == "" {
		return "GET"
	}
	return m
}
