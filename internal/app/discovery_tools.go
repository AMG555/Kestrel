package app

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"kestrel/internal/config"
	"kestrel/internal/database"
	"kestrel/internal/discovery"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"

	"go.uber.org/zap"
)

const (
	maxDiscoverySeeds      = 20
	maxSurfaceListLimit    = 500
	maxSurfaceGraphNodes   = 1000
	maxSurfaceGraphEdges   = 2000
	defaultSurfaceListRows = 100
	defaultSurfaceGraphN   = 150
	defaultSurfaceGraphE   = 300
)

// registerDiscoveryTools registers the opt-in bounded surface crawler and
// project exploration graph. Off by default: unless discovery.enabled is true
// no tool exists and no request is made. A crawl requires the current
// conversation to be bound to a project, enforces that project's scope_json
// allowlist and excludes, blocks cloud metadata endpoints, and refuses private
// or loopback destinations unless discovery.allow_private is explicitly set.
func registerDiscoveryTools(mcpServer *mcp.Server, db *database.DB, cfg *config.Config, logger *zap.Logger) {
	if mcpServer == nil || db == nil || cfg == nil || !cfg.Discovery.Enabled {
		if logger != nil {
			logger.Debug("discovery tools not registered (not enabled)")
		}
		return
	}

	crawlTool := mcp.Tool{
		Name: builtin.ToolCrawlSurface,
		Description: "Bounded, scope-enforced surface crawl that maps a target into the project exploration graph. " +
			"Fetches only http/https GET requests to seed URLs that are explicitly allowed by the project's scope_json targets/domains and not in its exclude list; cloud metadata endpoints and, unless discovery.allow_private is set, loopback/private addresses are refused before any request. " +
			"Extracts links, forms (without submitting them), scripts, styles/assets, iframes, robots.txt sitemap directives, sitemap entries, inline/external script candidate paths and OpenAPI/Swagger/Postman declared endpoints. " +
			"Each crawl is bounded by the configured page, depth, body, per-request and total-duration limits; optional max_pages/max_depth can narrow those limits but never widen them. " +
			"Results are persisted per project and can be read with list_surface_nodes and get_surface_graph. " +
			"The graph is machine-observed discovery metadata: a discovered endpoint or form is a surface reference, not proof it was tested or is exploitable. Requires the current conversation to be bound to a project.",
		ShortDescription: "Bounded scope-enforced surface crawl into project graph",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"seeds": map[string]interface{}{
					"type":        "array",
					"items":       map[string]interface{}{"type": "string"},
					"description": "Explicit starting http/https URLs in project scope (at most 20). Each seed is validated before any request is made.",
				},
				"max_pages": map[string]interface{}{
					"type":        "integer",
					"description": "Optional page budget for this crawl, capped by discovery.max_pages.",
				},
				"max_depth": map[string]interface{}{
					"type":        "integer",
					"description": "Optional link depth from the seeds, capped by discovery.max_depth.",
				},
			},
			"required": []string{"seeds"},
		},
	}
	mcpServer.RegisterTool(crawlTool, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		projectID, convID, err := testCoverageProject(db, ctx)
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		seeds, err := discoverySeedsArg(args)
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		if len(seeds) == 0 {
			return textResult("error: at least one seed URL is required (http or https)", true), nil
		}
		if len(seeds) > maxDiscoverySeeds {
			return textResult(fmt.Sprintf("error: at most %d seed URLs are allowed per crawl", maxDiscoverySeeds), true), nil
		}
		proj, err := db.GetProject(projectID)
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		opts := discovery.Options{
			ScopeJSON:          proj.ScopeJSON,
			Seeds:              seeds,
			AllowPrivate:       cfg.Discovery.AllowPrivate,
			MaxPages:           cfg.Discovery.EffectiveMaxPages(),
			MaxDepth:           cfg.Discovery.EffectiveMaxDepth(),
			MaxBodyBytes:       cfg.Discovery.EffectiveMaxBodyBytes(),
			RequestTimeout:     time.Duration(cfg.Discovery.EffectiveTimeoutSeconds()) * time.Second,
			MaxDuration:        time.Duration(cfg.Discovery.EffectiveMaxDurationSeconds()) * time.Second,
			PassiveFingerprint: cfg.TechFingerprint.Enabled,
			ScriptAnalysis:     cfg.JSAnalysis.Enabled,
			HeaderAnalysis:     cfg.HeaderAnalysis.Enabled,
		}
		if v, ok := args["max_pages"]; ok && v != nil {
			requested, convErr := optionalPositiveIntArg(v, "max_pages")
			if convErr != nil {
				return textResult("error: "+convErr.Error(), true), nil
			}
			if requested > 0 && requested < opts.MaxPages {
				opts.MaxPages = requested
			}
		}
		if v, ok := args["max_depth"]; ok && v != nil {
			requested, convErr := optionalNonNegativeIntArg(v, "max_depth")
			if convErr != nil {
				return textResult("error: "+convErr.Error(), true), nil
			}
			if requested >= 0 && requested < opts.MaxDepth {
				opts.MaxDepth = requested
			}
		}

		result, err := discovery.Crawl(ctx, opts)
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		run, err := db.SaveDiscoveryResult(projectID, convID, result)
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		if logger != nil {
			logger.Info("surface crawl saved",
				zap.String("project_id", projectID),
				zap.String("run_id", run.ID),
				zap.Int("pages_fetched", run.PagesFetched),
				zap.Int("nodes_seen", run.NodesSeen),
				zap.Int("edges_seen", run.EdgesSeen),
				zap.Bool("truncated", run.Truncated),
			)
		}
		payload := map[string]interface{}{
			"run_id":               run.ID,
			"project_id":           projectID,
			"seeds":                run.Seeds,
			"pages_fetched":        run.PagesFetched,
			"nodes_seen":           run.NodesSeen,
			"edges_seen":           run.EdgesSeen,
			"counts_by_kind":       discoveryKindCounts(result.Nodes),
			"truncated":            run.Truncated,
			"skipped_out_of_scope": run.SkippedOutOfScope,
			"skipped_unsafe":       run.SkippedUnsafe,
			"skipped_depth":        run.SkippedDepth,
			"skipped_page_limit":   run.SkippedPageLimit,
			"error_count":          run.ErrorCount,
			"errors":               run.Errors,
			"limits": map[string]interface{}{
				"max_pages":            run.MaxPages,
				"max_depth":            run.MaxDepth,
				"max_body_bytes":       run.MaxBodyBytes,
				"timeout_seconds":      run.TimeoutSeconds,
				"max_duration_seconds": run.MaxDurationSeconds,
				"allow_private":        run.AllowPrivate,
				"tech_fingerprint":     cfg.TechFingerprint.Enabled,
				"javascript_analysis":  cfg.JSAnalysis.Enabled,
				"header_analysis":      cfg.HeaderAnalysis.Enabled,
			},
			"technologies":  summarizeDiscoveryTechnologies(result.Nodes),
			"nodes_preview": discoveryNodePreview(result.Nodes, 100),
			"note":          "Machine-observed discovery metadata only: discovered nodes and endpoints are untested surface references, not proof of testing or exploitability. Query list_surface_nodes or get_surface_graph for the persisted graph.",
		}
		if cfg.TechFingerprint.Enabled {
			payload["fingerprint_note"] = "Passive technology detections are rule-based hints from observed response headers and textual bodies. Headers can be spoofed and a detection is not proof of software or a version and never a vulnerability finding; per-node evidence is stored under attributes.technologies."
		}
		if cfg.JSAnalysis.Enabled {
			payload["javascript_analysis"] = summarizeDiscoveryJavaScript(result.Nodes)
			payload["javascript_note"] = "JavaScript analysis is a static, non-executing text scan of fetched scripts and inline scripts only. Endpoint references, secret candidates and DOM-XSS source-to-sink leads are triage hints, not proof of existence, validity or exploitability; secret values and source excerpts are never returned or stored, and source maps are never fetched."
		}
		if cfg.HeaderAnalysis.Enabled {
			payload["header_analysis"] = summarizeDiscoveryHeaderAnalysis(result.Nodes)
			payload["header_analysis_note"] = "Header analysis is a static, local-only check of response headers already fetched during the crawl. Cookie values are never returned or stored; per-node summaries are counts by rule under attributes.header_analysis. Leads are triage hints about header posture, not proof of a vulnerability."
		}
		return jsonResult(payload, false), nil
	})

	listTool := mcp.Tool{
		Name: builtin.ToolListSurfaceNodes,
		Description: "List persisted discovery-graph nodes for the current project conversation, optionally filtered by kind, host, HTTP method or a substring query over URL/title/host. " +
			"Nodes are machine-observed crawl metadata (page, endpoint, form, script, asset, robots, sitemap, api_spec), not evidence that anything was tested or exploitable.",
		ShortDescription: "List discovered surface nodes for the project graph",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"kind":   map[string]interface{}{"type": "string", "description": "Optional node kind filter: page | endpoint | form | script | asset | robots | sitemap | api_spec."},
				"host":   map[string]interface{}{"type": "string", "description": "Optional exact host filter."},
				"method": map[string]interface{}{"type": "string", "description": "Optional HTTP method filter (e.g. GET, POST)."},
				"query":  map[string]interface{}{"type": "string", "description": "Optional case-insensitive substring match over URL, title, host and method."},
				"limit":  map[string]interface{}{"type": "integer", "description": "Maximum nodes to return (default 100, max 500)."},
			},
		},
	}
	mcpServer.RegisterTool(listTool, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		projectID, _, err := testCoverageProject(db, ctx)
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		limit := defaultSurfaceListRows
		if v, ok := args["limit"]; ok && v != nil {
			requested, convErr := optionalPositiveIntArg(v, "limit")
			if convErr != nil {
				return textResult("error: "+convErr.Error(), true), nil
			}
			if requested > 0 {
				limit = requested
			}
		}
		if limit > maxSurfaceListLimit {
			limit = maxSurfaceListLimit
		}
		nodes, truncated, err := db.ListDiscoveryNodes(projectID, discovery.NodeFilter{
			Kind:   strArg(args, "kind"),
			Host:   strArg(args, "host"),
			Method: strArg(args, "method"),
			Query:  strArg(args, "query"),
		}, limit)
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		payload := map[string]interface{}{
			"project_id": projectID,
			"count":      len(nodes),
			"truncated":  truncated,
			"nodes":      nodes,
		}
		if len(nodes) == 0 {
			payload["note"] = "No matching discovered surface nodes. Run crawl_surface first or broaden the filter."
		}
		return jsonResult(payload, false), nil
	})

	graphTool := mcp.Tool{
		Name: builtin.ToolGetSurfaceGraph,
		Description: "Return a bounded view of the current project's discovery graph: persisted nodes, directed edges (link, form, script, asset, iframe, sitemap, robots_sitemap, redirect, spec_endpoint, inline_script, script_endpoint) and the latest crawl run metadata. " +
			"Discovery graph data is machine-observed surface mapping, not proof of testing, finding validity or exploitability.",
		ShortDescription: "Get project discovery graph nodes, edges and latest run",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"max_nodes": map[string]interface{}{"type": "integer", "description": "Maximum nodes to include (default 150, max 1000)."},
				"max_edges": map[string]interface{}{"type": "integer", "description": "Maximum edges to include (default 300, max 2000)."},
			},
		},
	}
	mcpServer.RegisterTool(graphTool, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		projectID, _, err := testCoverageProject(db, ctx)
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		maxNodes := defaultSurfaceGraphN
		if v, ok := args["max_nodes"]; ok && v != nil {
			requested, convErr := optionalPositiveIntArg(v, "max_nodes")
			if convErr != nil {
				return textResult("error: "+convErr.Error(), true), nil
			}
			if requested > 0 {
				maxNodes = requested
			}
		}
		if maxNodes > maxSurfaceGraphNodes {
			maxNodes = maxSurfaceGraphNodes
		}
		maxEdges := defaultSurfaceGraphE
		if v, ok := args["max_edges"]; ok && v != nil {
			requested, convErr := optionalPositiveIntArg(v, "max_edges")
			if convErr != nil {
				return textResult("error: "+convErr.Error(), true), nil
			}
			if requested > 0 {
				maxEdges = requested
			}
		}
		if maxEdges > maxSurfaceGraphEdges {
			maxEdges = maxSurfaceGraphEdges
		}
		graph, err := db.GetDiscoveryGraph(projectID, maxNodes, maxEdges)
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		return jsonResult(map[string]interface{}{
			"project_id": graph.ProjectID,
			"node_count": graph.NodeCount,
			"edge_count": graph.EdgeCount,
			"truncated":  graph.Truncated,
			"nodes":      graph.Nodes,
			"edges":      graph.Edges,
			"latest_run": graph.LatestRun,
		}, false), nil
	})
}

func discoverySeedsArg(args map[string]interface{}) ([]string, error) {
	raw, ok := args["seeds"]
	if !ok || raw == nil {
		return nil, nil
	}
	if single, ok := raw.(string); ok {
		single = strings.TrimSpace(single)
		if single == "" {
			return nil, nil
		}
		return []string{single}, nil
	}
	values, err := stringSliceArg(raw)
	if err != nil {
		return nil, fmt.Errorf("seeds: %w", err)
	}
	out := make([]string, 0, len(values))
	for _, value := range values {
		if v := strings.TrimSpace(value); v != "" {
			out = append(out, v)
		}
	}
	return out, nil
}

func optionalPositiveIntArg(raw interface{}, field string) (int, error) {
	var value int
	switch typed := raw.(type) {
	case float64:
		if typed != float64(int(typed)) {
			return 0, fmt.Errorf("%s must be an integer", field)
		}
		value = int(typed)
	case int:
		value = typed
	case int64:
		value = int(typed)
	default:
		return 0, fmt.Errorf("%s must be an integer", field)
	}
	if value <= 0 {
		return 0, fmt.Errorf("%s must be a positive integer", field)
	}
	return value, nil
}

func optionalNonNegativeIntArg(raw interface{}, field string) (int, error) {
	var value int
	switch typed := raw.(type) {
	case float64:
		if typed != float64(int(typed)) {
			return 0, fmt.Errorf("%s must be an integer", field)
		}
		value = int(typed)
	case int:
		value = typed
	case int64:
		value = int(typed)
	default:
		return 0, fmt.Errorf("%s must be an integer", field)
	}
	if value < 0 {
		return 0, fmt.Errorf("%s must be zero or a positive integer", field)
	}
	return value, nil
}

func discoveryKindCounts(nodes []*discovery.Node) map[string]int {
	counts := make(map[string]int)
	for _, node := range nodes {
		if node != nil {
			counts[node.Kind]++
		}
	}
	return counts
}

func discoveryNodePreview(nodes []*discovery.Node, limit int) []map[string]interface{} {
	if limit <= 0 {
		return nil
	}
	// Stable preview: kind then URL, matching the list tool's ordering.
	sorted := make([]*discovery.Node, 0, len(nodes))
	for _, node := range nodes {
		if node != nil {
			sorted = append(sorted, node)
		}
	}
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].Kind != sorted[j].Kind {
			return sorted[i].Kind < sorted[j].Kind
		}
		return sorted[i].URL < sorted[j].URL
	})
	if len(sorted) > limit {
		sorted = sorted[:limit]
	}
	out := make([]map[string]interface{}, 0, len(sorted))
	for _, node := range sorted {
		item := map[string]interface{}{
			"kind": node.Kind,
			"url":  node.URL,
		}
		if node.Method != "" {
			item["method"] = node.Method
		}
		if node.StatusCode != 0 {
			item["status_code"] = node.StatusCode
		}
		if node.Title != "" {
			item["title"] = node.Title
		}
		out = append(out, item)
	}
	return out
}
