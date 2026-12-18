package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"kestrel/internal/authctx"
	"kestrel/internal/config"
	"kestrel/internal/database"
	"kestrel/internal/discovery"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"

	"go.uber.org/zap"
)

func newDiscoveryEnv(t *testing.T, enabled bool, scopeJSON string, configure func(*config.Config)) (*mcp.Server, context.Context, *database.DB, *database.Project, *database.Conversation) {
	t.Helper()
	db, err := database.NewDB(filepath.Join(t.TempDir(), "discovery.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	proj, err := db.CreateProject(&database.Project{Name: "Discovery", ScopeJSON: scopeJSON})
	if err != nil {
		t.Fatal(err)
	}
	conv, err := db.CreateConversation("discovery", database.ConversationCreateMeta{ProjectID: proj.ID})
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.Discovery.Enabled = enabled
	cfg.Discovery.AllowPrivate = true
	cfg.Discovery.MaxPages = 10
	cfg.Discovery.MaxDepth = 2
	cfg.Discovery.MaxBodyBytes = 64 * 1024
	cfg.Discovery.TimeoutSeconds = 5
	cfg.Discovery.MaxDurationSeconds = 10
	if configure != nil {
		configure(cfg)
	}
	server := mcp.NewServer(zap.NewNop())
	registerDiscoveryTools(server, db, cfg, zap.NewNop())
	ctx := mcp.WithMCPConversationID(context.Background(), conv.ID)
	return server, ctx, db, proj, conv
}

func newDiscoveryFixtureServer(t *testing.T) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/robots.txt", "/sitemap.xml":
			http.NotFound(w, r)
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><head><title>Root</title><script src="/app.js"></script></head><body>
<a href="/next">Next page</a>
<a href="/openapi.json">API</a>
<form action="/submit" method="post"><input name="email" type="email" required></form>
</body></html>`))
		case "/next":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><head><title>Next</title></head><body>done</body></html>`))
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = w.Write([]byte(`fetch("/api/items");`))
		case "/openapi.json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"openapi":"3.0.0","info":{"title":"API","version":"1"},"servers":[{"url":"%s"}],"paths":{"/pets":{"get":{}}}}`, serverURLFromRequest(r))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)
	return server
}

func serverURLFromRequest(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func TestDiscoveryToolsDisabledByDefault(t *testing.T) {
	server, _, _, _, _ := newDiscoveryEnv(t, false, "", nil)
	for _, name := range []string{builtin.ToolCrawlSurface, builtin.ToolListSurfaceNodes, builtin.ToolGetSurfaceGraph} {
		if server.ToolExists(name) {
			t.Fatalf("%s must not register when discovery.enabled is false", name)
		}
	}
	server2 := mcp.NewServer(zap.NewNop())
	registerDiscoveryTools(server2, nil, nil, zap.NewNop())
	if server2.ToolExists(builtin.ToolCrawlSurface) {
		t.Fatal("discovery tool registered with nil db/config")
	}
}

func TestDiscoveryToolsCrawlListAndGraph(t *testing.T) {
	fixture := newDiscoveryFixtureServer(t)
	scope := fmt.Sprintf(`{"targets":[%q],"exclude":[]}`, fixture.URL)
	server, ctx, db, proj, _ := newDiscoveryEnv(t, true, scope, nil)
	for _, name := range []string{builtin.ToolCrawlSurface, builtin.ToolListSurfaceNodes, builtin.ToolGetSurfaceGraph} {
		if !server.ToolExists(name) {
			t.Fatalf("%s not registered when enabled", name)
		}
	}

	result, _, err := server.CallTool(ctx, builtin.ToolCrawlSurface, map[string]interface{}{
		"seeds": []interface{}{fixture.URL + "/"},
	})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("crawl result=%#v err=%v text=%s", result, err, toolResultText(result))
	}
	var crawlOut struct {
		RunID        string         `json:"run_id"`
		ProjectID    string         `json:"project_id"`
		PagesFetched int            `json:"pages_fetched"`
		NodesSeen    int            `json:"nodes_seen"`
		EdgesSeen    int            `json:"edges_seen"`
		CountsByKind map[string]int `json:"counts_by_kind"`
		Truncated    bool           `json:"truncated"`
	}
	if err := json.Unmarshal([]byte(toolResultText(result)), &crawlOut); err != nil {
		t.Fatalf("decode crawl output: %v\n%s", err, toolResultText(result))
	}
	if crawlOut.RunID == "" || crawlOut.ProjectID != proj.ID || crawlOut.PagesFetched == 0 || crawlOut.NodesSeen == 0 || crawlOut.EdgesSeen == 0 {
		t.Fatalf("unexpected crawl summary: %+v", crawlOut)
	}
	if crawlOut.CountsByKind[discovery.KindPage] == 0 || crawlOut.CountsByKind[discovery.KindForm] == 0 ||
		crawlOut.CountsByKind[discovery.KindEndpoint] == 0 || crawlOut.CountsByKind[discovery.KindScript] == 0 ||
		crawlOut.CountsByKind[discovery.KindAPISpec] == 0 {
		t.Fatalf("missing discovered kinds: %#v", crawlOut.CountsByKind)
	}
	run, err := db.GetLatestDiscoveryRun(proj.ID)
	if err != nil || run == nil || run.ID != crawlOut.RunID || run.ConversationID == "" {
		t.Fatalf("persisted run = %+v err=%v", run, err)
	}

	listResult, _, err := server.CallTool(ctx, builtin.ToolListSurfaceNodes, map[string]interface{}{"kind": "form"})
	if err != nil || listResult == nil || listResult.IsError {
		t.Fatalf("list result=%#v err=%v text=%s", listResult, err, toolResultText(listResult))
	}
	var listOut struct {
		ProjectID string            `json:"project_id"`
		Count     int               `json:"count"`
		Nodes     []*discovery.Node `json:"nodes"`
	}
	if err := json.Unmarshal([]byte(toolResultText(listResult)), &listOut); err != nil {
		t.Fatalf("decode list output: %v", err)
	}
	if listOut.ProjectID != proj.ID || listOut.Count != 1 || len(listOut.Nodes) != 1 || listOut.Nodes[0].Kind != discovery.KindForm || listOut.Nodes[0].Method != "POST" {
		t.Fatalf("form list = %+v", listOut)
	}
	if !strings.HasSuffix(listOut.Nodes[0].URL, "/submit") {
		t.Fatalf("form URL = %s", listOut.Nodes[0].URL)
	}

	queryResult, _, err := server.CallTool(ctx, builtin.ToolListSurfaceNodes, map[string]interface{}{"query": "Next"})
	if err != nil || queryResult == nil || queryResult.IsError {
		t.Fatalf("query result=%#v err=%v", queryResult, err)
	}
	if text := toolResultText(queryResult); !strings.Contains(text, "/next") || !strings.Contains(text, "Next") {
		t.Fatalf("query output missing page: %s", text)
	}
	emptyResult, _, err := server.CallTool(ctx, builtin.ToolListSurfaceNodes, map[string]interface{}{"kind": "sitemap", "query": "no-such-node"})
	if err != nil || emptyResult == nil || emptyResult.IsError || !strings.Contains(toolResultText(emptyResult), `"count": 0`) {
		t.Fatalf("empty list result=%#v err=%v text=%s", emptyResult, err, toolResultText(emptyResult))
	}

	graphResult, _, err := server.CallTool(ctx, builtin.ToolGetSurfaceGraph, map[string]interface{}{"max_nodes": 2, "max_edges": 2})
	if err != nil || graphResult == nil || graphResult.IsError {
		t.Fatalf("graph result=%#v err=%v text=%s", graphResult, err, toolResultText(graphResult))
	}
	var graphOut struct {
		ProjectID string            `json:"project_id"`
		NodeCount int               `json:"node_count"`
		EdgeCount int               `json:"edge_count"`
		Truncated bool              `json:"truncated"`
		Nodes     []*discovery.Node `json:"nodes"`
		Edges     []*discovery.Edge `json:"edges"`
		LatestRun *discovery.Run    `json:"latest_run"`
	}
	if err := json.Unmarshal([]byte(toolResultText(graphResult)), &graphOut); err != nil {
		t.Fatalf("decode graph output: %v", err)
	}
	if graphOut.ProjectID != proj.ID || graphOut.NodeCount != 2 || graphOut.EdgeCount != 2 || !graphOut.Truncated || len(graphOut.Nodes) != 2 || len(graphOut.Edges) != 2 || graphOut.LatestRun == nil || graphOut.LatestRun.ID != crawlOut.RunID {
		t.Fatalf("graph output = %+v", graphOut)
	}
}

func TestDiscoveryToolsConfigNarrowsBudgetAndRejectsInvalidArgs(t *testing.T) {
	fixture := newDiscoveryFixtureServer(t)
	scope := fmt.Sprintf(`{"targets":[%q]}`, fixture.URL)
	server, ctx, _, _, _ := newDiscoveryEnv(t, true, scope, func(cfg *config.Config) {
		cfg.Discovery.MaxPages = 1
		cfg.Discovery.MaxDepth = 1
	})
	// Requesting a wider budget cannot exceed the configured cap.
	result, _, err := server.CallTool(ctx, builtin.ToolCrawlSurface, map[string]interface{}{
		"seeds":     []interface{}{fixture.URL + "/"},
		"max_pages": 100,
		"max_depth": 5,
	})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("capped crawl result=%#v err=%v text=%s", result, err, toolResultText(result))
	}
	var out struct {
		PagesFetched     int  `json:"pages_fetched"`
		Truncated        bool `json:"truncated"`
		SkippedPageLimit int  `json:"skipped_page_limit"`
	}
	if err := json.Unmarshal([]byte(toolResultText(result)), &out); err != nil {
		t.Fatal(err)
	}
	if out.PagesFetched != 1 || !out.Truncated || out.SkippedPageLimit == 0 {
		t.Fatalf("configured page cap not enforced: %+v", out)
	}

	// A project with no scope_json refuses to crawl (fail-closed).
	noScopeServer, noScopeCtx, noScopeDB, noScopeProj, _ := newDiscoveryEnv(t, true, "", nil)
	noScopeResult, _, err := noScopeServer.CallTool(noScopeCtx, builtin.ToolCrawlSurface, map[string]interface{}{
		"seeds": []interface{}{fixture.URL + "/"},
	})
	if err != nil || noScopeResult == nil || !noScopeResult.IsError || !strings.Contains(toolResultText(noScopeResult), "scope_json") {
		t.Fatalf("crawl without scope_json accepted: %#v err=%v", noScopeResult, err)
	}
	if run, _ := noScopeDB.GetLatestDiscoveryRun(noScopeProj.ID); run != nil {
		t.Fatalf("failed crawl persisted a run: %+v", run)
	}

	invalidCalls := []map[string]interface{}{
		{"seeds": []interface{}{}},
		{"seeds": []interface{}{123}},
		{"seeds": []interface{}{fixture.URL}, "max_pages": 0},
		{"seeds": []interface{}{fixture.URL}, "max_pages": "many"},
		{"seeds": []interface{}{fixture.URL}, "max_depth": -1},
		{"seeds": []interface{}{fixture.URL}, "max_depth": 1.5},
	}
	for _, args := range invalidCalls {
		res, _, err := server.CallTool(ctx, builtin.ToolCrawlSurface, args)
		if err != nil || res == nil || !res.IsError {
			t.Fatalf("invalid crawl args %v accepted: %#v err=%v", args, res, err)
		}
	}
	for _, args := range []map[string]interface{}{
		{"limit": 0},
		{"limit": "ten"},
	} {
		res, _, err := server.CallTool(ctx, builtin.ToolListSurfaceNodes, args)
		if err != nil || res == nil || !res.IsError {
			t.Fatalf("invalid list args %v accepted: %#v err=%v", args, res, err)
		}
	}
	for _, args := range []map[string]interface{}{
		{"max_nodes": 0},
		{"max_edges": -2},
	} {
		res, _, err := server.CallTool(ctx, builtin.ToolGetSurfaceGraph, args)
		if err != nil || res == nil || !res.IsError {
			t.Fatalf("invalid graph args %v accepted: %#v err=%v", args, res, err)
		}
	}
	// Unbound conversation is refused by every discovery tool.
	for _, name := range []string{builtin.ToolCrawlSurface, builtin.ToolListSurfaceNodes, builtin.ToolGetSurfaceGraph} {
		res, _, err := server.CallTool(context.Background(), name, map[string]interface{}{"seeds": []interface{}{fixture.URL + "/"}})
		if err != nil || res == nil || !res.IsError {
			t.Fatalf("unbound conversation accepted for %s: %#v err=%v", name, res, err)
		}
	}
}

func TestDiscoveryToolsAuthorizationRequiresProjectPermissions(t *testing.T) {
	fixture := newDiscoveryFixtureServer(t)
	scope := fmt.Sprintf(`{"targets":[%q]}`, fixture.URL)
	server, _, db, _, conv := newDiscoveryEnv(t, true, scope, nil)
	if !server.ToolExists(builtin.ToolCrawlSurface) {
		t.Fatal("authorization test expected enabled discovery tools")
	}
	user, err := db.CreateRBACUser("discovery-user", "Discovery User", "hash", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	authorize := mcpToolAuthorizer(db)
	ctxBase := mcp.WithMCPConversationID(context.Background(), conv.ID)

	readOnly := authctx.NewPrincipal(user.ID, user.Username, database.RBACScopeAll, map[string]bool{"project:read": true})
	readCtx := authctx.WithPrincipal(ctxBase, readOnly)
	if err := authorize(readCtx, builtin.ToolListSurfaceNodes, nil); err != nil {
		t.Fatalf("project:read should authorize list_surface_nodes: %v", err)
	}
	if err := authorize(readCtx, builtin.ToolGetSurfaceGraph, nil); err != nil {
		t.Fatalf("project:read should authorize get_surface_graph: %v", err)
	}
	if err := authorize(readCtx, builtin.ToolCrawlSurface, nil); err == nil {
		t.Fatal("crawl_surface was allowed without project:write")
	}

	writer := authctx.NewPrincipal(user.ID, user.Username, database.RBACScopeAll, map[string]bool{"project:write": true})
	writeCtx := authctx.WithPrincipal(ctxBase, writer)
	if err := authorize(writeCtx, builtin.ToolCrawlSurface, nil); err != nil {
		t.Fatalf("project:write should authorize crawl_surface: %v", err)
	}
	if err := authorize(writeCtx, builtin.ToolListSurfaceNodes, nil); err == nil {
		t.Fatal("list_surface_nodes was allowed without project:read")
	}
	if err := authorize(writeCtx, builtin.ToolGetSurfaceGraph, nil); err == nil {
		t.Fatal("get_surface_graph was allowed without project:read")
	}

	unbound, err := db.CreateConversation("unbound", database.ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	unboundCtx := authctx.WithPrincipal(mcp.WithMCPConversationID(context.Background(), unbound.ID), writer)
	if err := authorize(unboundCtx, builtin.ToolCrawlSurface, nil); err == nil {
		t.Fatal("unbound conversation was allowed to crawl a project")
	}
	if err := authorize(unboundCtx, builtin.ToolListSurfaceNodes, nil); err == nil {
		t.Fatal("unbound conversation was allowed to read a project graph")
	}
}
