package database

import (
	"testing"
	"time"

	"kestrel/internal/discovery"
)

func TestDiscoverySaveUpsertListGraphAndDeleteCascade(t *testing.T) {
	db := newCoverageTestDB(t)
	proj, err := db.CreateProject(&Project{Name: "Discovery"})
	if err != nil {
		t.Fatal(err)
	}
	other, err := db.CreateProject(&Project{Name: "Other"})
	if err != nil {
		t.Fatal(err)
	}

	pageKey := "url:http://example.test/"
	loginKey := discovery.EndpointNodeKey("POST", "http://example.test/login")
	formKey := discovery.FormNodeKey("POST", "http://example.test/login", []string{"user", "pass"})
	assetKey := "url:http://example.test/app.css"
	started := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	finished := started.Add(2 * time.Second)
	first := &discovery.Result{
		Seeds:             []string{"http://example.test/"},
		StartedAt:         started,
		FinishedAt:        finished,
		PagesFetched:      2,
		SkippedOutOfScope: 3,
		SkippedUnsafe:     1,
		SkippedDepth:      4,
		SkippedPageLimit:  5,
		ErrorCount:        1,
		Errors:            []string{"boom"},
		Truncated:         true,
		MaxPages:          25,
		MaxDepth:          2,
		MaxBodyBytes:      1024,
		TimeoutSeconds:    10,
		MaxDuration:       60,
		AllowPrivate:      true,
		Nodes: []*discovery.Node{
			{NodeKey: pageKey, Kind: discovery.KindPage, URL: "http://example.test/", Host: "example.test", StatusCode: 200, ContentType: "text/html", Title: "Home", Depth: 0, DiscoveredFrom: "seed", Attributes: map[string]interface{}{"a": "1"}},
			{NodeKey: loginKey, Kind: discovery.KindEndpoint, URL: "http://example.test/login", Host: "example.test", Method: "POST", Depth: 2, DiscoveredFrom: "api_spec", Attributes: map[string]interface{}{"source": "api_spec"}},
			{NodeKey: formKey, Kind: discovery.KindForm, URL: "http://example.test/login", Host: "example.test", Method: "POST", Depth: 1, DiscoveredFrom: "form", Attributes: map[string]interface{}{"field_count": 2}},
		},
		Edges: []*discovery.Edge{
			{FromKey: pageKey, ToKey: loginKey, Kind: discovery.EdgeLink, Label: "login"},
			{FromKey: pageKey, ToKey: formKey, Kind: discovery.EdgeForm},
		},
	}
	run1, err := db.SaveDiscoveryResult(proj.ID, "conv-1", first)
	if err != nil {
		t.Fatal(err)
	}
	if run1.ID == "" || run1.ProjectID != proj.ID || run1.ConversationID != "conv-1" {
		t.Fatalf("run1 = %+v", run1)
	}
	if run1.NodesSeen != 3 || run1.EdgesSeen != 2 || run1.PagesFetched != 2 || !run1.Truncated || !run1.AllowPrivate {
		t.Fatalf("run1 counts = %+v", run1)
	}
	if run1.ErrorCount != 1 || len(run1.Errors) != 1 || run1.Errors[0] != "boom" {
		t.Fatalf("run1 errors = %+v", run1.Errors)
	}
	if len(first.Nodes[0].ID) == 0 || len(first.Edges[0].ID) == 0 {
		t.Fatal("saved result did not assign node/edge IDs")
	}

	nodes, truncated, err := db.ListDiscoveryNodes(proj.ID, discovery.NodeFilter{}, 0)
	if err != nil || truncated || len(nodes) != 3 {
		t.Fatalf("nodes = %v truncated=%v err=%v", nodes, truncated, err)
	}
	if nodes[0].Kind != discovery.KindEndpoint || nodes[1].Kind != discovery.KindForm || nodes[2].Kind != discovery.KindPage {
		t.Fatalf("unexpected deterministic order: %s, %s, %s", nodes[0].Kind, nodes[1].Kind, nodes[2].Kind)
	}
	if nodes[2].Attributes["a"] != "1" || nodes[0].Attributes["source"] != "api_spec" {
		t.Fatalf("attributes not persisted: %#v / %#v", nodes[2].Attributes, nodes[0].Attributes)
	}
	pageID := nodes[2].ID
	pageCreated := nodes[2].CreatedAt

	if got, _, _ := db.ListDiscoveryNodes(proj.ID, discovery.NodeFilter{Kind: discovery.KindEndpoint}, 0); len(got) != 1 || got[0].NodeKey != loginKey {
		t.Fatalf("kind filter = %+v", got)
	}
	if got, _, _ := db.ListDiscoveryNodes(proj.ID, discovery.NodeFilter{Host: "EXAMPLE.TEST", Method: "post"}, 0); len(got) != 2 {
		t.Fatalf("host/method filter = %+v", got)
	}
	if got, _, _ := db.ListDiscoveryNodes(proj.ID, discovery.NodeFilter{Query: "home"}, 0); len(got) != 1 || got[0].NodeKey != pageKey {
		t.Fatalf("query filter = %+v", got)
	}
	if got, _, _ := db.ListDiscoveryNodes(proj.ID, discovery.NodeFilter{Query: "100%"}, 0); len(got) != 0 {
		t.Fatalf("escaped LIKE query returned %+v", got)
	}
	limited, limitedTrunc, err := db.ListDiscoveryNodes(proj.ID, discovery.NodeFilter{}, 1)
	if err != nil || !limitedTrunc || len(limited) != 1 {
		t.Fatalf("limited nodes = %v truncated=%v err=%v", limited, limitedTrunc, err)
	}

	edges, edgeTrunc, err := db.ListDiscoveryEdges(proj.ID, 0)
	if err != nil || edgeTrunc || len(edges) != 2 {
		t.Fatalf("edges = %v truncated=%v err=%v", edges, edgeTrunc, err)
	}
	if edges[0].FromKey != pageKey || edges[0].ToKey != formKey && edges[0].ToKey != loginKey {
		t.Fatalf("edge keys not resolved: %+v", edges[0])
	}
	for _, edge := range edges {
		if edge.FromNodeID == "" || edge.ToNodeID == "" {
			t.Fatalf("edge missing node ids: %+v", edge)
		}
	}

	graph, err := db.GetDiscoveryGraph(proj.ID, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	if graph.ProjectID != proj.ID || graph.NodeCount != 1 || graph.EdgeCount != 1 || !graph.Truncated || graph.LatestRun == nil || graph.LatestRun.ID != run1.ID {
		t.Fatalf("graph = %+v", graph)
	}

	// Second crawl updates existing rows idempotently, preserves IDs/first run,
	// and keeps old attributes when the new observation has none.
	started2 := started.Add(time.Minute)
	second := &discovery.Result{
		Seeds:        []string{"http://example.test/"},
		StartedAt:    started2,
		FinishedAt:   started2.Add(time.Second),
		PagesFetched: 3,
		Nodes: []*discovery.Node{
			{NodeKey: pageKey, Kind: discovery.KindPage, URL: "http://example.test/", Host: "example.test", StatusCode: 201, ContentType: "text/html", Title: "Updated", Depth: 1, DiscoveredFrom: "link"},
			{NodeKey: loginKey, Kind: discovery.KindEndpoint, URL: "http://example.test/login", Host: "example.test", Method: "POST", Depth: 1, DiscoveredFrom: "api_spec"},
			{NodeKey: assetKey, Kind: discovery.KindAsset, URL: "http://example.test/app.css", Host: "example.test", Depth: 2, DiscoveredFrom: "asset"},
		},
		Edges: []*discovery.Edge{
			{FromKey: pageKey, ToKey: loginKey, Kind: discovery.EdgeLink, Label: "login v2"},
			{FromKey: pageKey, ToKey: assetKey, Kind: discovery.EdgeAsset},
		},
	}
	oldEdgeID := ""
	for _, edge := range edges {
		if edge.Kind == discovery.EdgeLink {
			oldEdgeID = edge.ID
		}
	}
	run2, err := db.SaveDiscoveryResult(proj.ID, "conv-2", second)
	if err != nil {
		t.Fatal(err)
	}
	allNodes, _, err := db.ListDiscoveryNodes(proj.ID, discovery.NodeFilter{}, 0)
	if err != nil || len(allNodes) != 4 {
		t.Fatalf("after second save nodes=%d err=%v", len(allNodes), err)
	}
	var updatedPage *discovery.Node
	for _, node := range allNodes {
		if node.NodeKey == pageKey {
			updatedPage = node
		}
	}
	if updatedPage == nil {
		t.Fatal("page node disappeared after upsert")
	}
	if updatedPage.ID != pageID {
		t.Fatalf("page node id changed: %s -> %s", pageID, updatedPage.ID)
	}
	if updatedPage.FirstRunID != run1.ID || updatedPage.LastRunID != run2.ID {
		t.Fatalf("run ancestry = first %s last %s", updatedPage.FirstRunID, updatedPage.LastRunID)
	}
	if !updatedPage.CreatedAt.Equal(pageCreated) {
		t.Fatalf("created_at changed: %v -> %v", pageCreated, updatedPage.CreatedAt)
	}
	if updatedPage.StatusCode != 201 || updatedPage.Title != "Updated" {
		t.Fatalf("page observation not updated: %+v", updatedPage)
	}
	if updatedPage.Depth != 0 {
		t.Fatalf("depth should keep the minimum observed depth 0, got %d", updatedPage.Depth)
	}
	if updatedPage.Attributes["a"] != "1" {
		t.Fatalf("existing attributes lost on empty update: %#v", updatedPage.Attributes)
	}
	// The form node from run 1 must still exist even though run 2 did not mention it.
	foundForm := false
	for _, node := range allNodes {
		if node.NodeKey == formKey {
			foundForm = true
		}
	}
	if !foundForm {
		t.Fatal("existing graph node removed by later run")
	}
	allEdges, _, err := db.ListDiscoveryEdges(proj.ID, 0)
	if err != nil || len(allEdges) != 3 {
		t.Fatalf("after second save edges=%v err=%v", allEdges, err)
	}
	for _, edge := range allEdges {
		if edge.Kind == discovery.EdgeLink && (edge.ID != oldEdgeID || edge.Label != "login v2") {
			t.Fatalf("existing edge not updated in place: %+v (old id %s)", edge, oldEdgeID)
		}
	}
	latest, err := db.GetLatestDiscoveryRun(proj.ID)
	if err != nil || latest == nil || latest.ID != run2.ID {
		t.Fatalf("latest run = %+v err=%v", latest, err)
	}
	runs, err := db.ListDiscoveryRuns(proj.ID, 10)
	if err != nil || len(runs) != 2 || runs[0].ID != run2.ID {
		t.Fatalf("runs = %+v err=%v", runs, err)
	}

	// Other projects never see this graph.
	if otherNodes, _, err := db.ListDiscoveryNodes(other.ID, discovery.NodeFilter{}, 0); err != nil || len(otherNodes) != 0 {
		t.Fatalf("other project nodes = %v err=%v", otherNodes, err)
	}
	if otherLatest, err := db.GetLatestDiscoveryRun(other.ID); err != nil || otherLatest != nil {
		t.Fatalf("other latest = %+v err=%v", otherLatest, err)
	}

	// Deleting the project cascades discovery runs/nodes/edges.
	if err := db.DeleteProject(proj.ID); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"discovery_runs", "discovery_nodes", "discovery_edges"} {
		var count int
		if err := db.QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&count); err != nil {
			t.Fatalf("count %s: %v", table, err)
		}
		if count != 0 {
			t.Fatalf("%s left %d row(s) after project delete", table, count)
		}
	}
}

func TestDiscoverySaveValidation(t *testing.T) {
	db := newCoverageTestDB(t)
	proj, err := db.CreateProject(&Project{Name: "Validation"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.SaveDiscoveryResult("", "", &discovery.Result{}); err == nil {
		t.Fatal("blank project id accepted")
	}
	if _, err := db.SaveDiscoveryResult(proj.ID, "", nil); err == nil {
		t.Fatal("nil result accepted")
	}
	if _, err := db.SaveDiscoveryResult(proj.ID, "", &discovery.Result{Nodes: []*discovery.Node{{Kind: discovery.KindPage, URL: "http://x/"}}}); err == nil {
		t.Fatal("node without node_key accepted")
	}
	badEdge := &discovery.Result{
		Nodes: []*discovery.Node{{NodeKey: "url:http://x/", Kind: discovery.KindPage, URL: "http://x/"}},
		Edges: []*discovery.Edge{{FromKey: "url:http://x/", ToKey: "missing", Kind: discovery.EdgeLink}},
	}
	if _, err := db.SaveDiscoveryResult(proj.ID, "", badEdge); err == nil {
		t.Fatal("edge referencing unknown node accepted")
	}
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM discovery_nodes`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("failed save left %d partial node(s)", count)
	}
	if _, _, err := db.ListDiscoveryNodes("", discovery.NodeFilter{}, 0); err == nil {
		t.Fatal("blank project id list accepted")
	}
	if _, _, err := db.ListDiscoveryEdges("", 0); err == nil {
		t.Fatal("blank project id edge list accepted")
	}
	if _, err := db.GetDiscoveryGraph("", 0, 0); err == nil {
		t.Fatal("blank project id graph accepted")
	}
}

func TestDiscoverySaveResolvesEdgesAgainstExistingGraph(t *testing.T) {
	db := newCoverageTestDB(t)
	proj, err := db.CreateProject(&Project{Name: "Cross-run edges"})
	if err != nil {
		t.Fatal(err)
	}
	rootKey := "url:http://existing.test/"
	assetKey := "url:http://existing.test/app.css"
	first := &discovery.Result{
		Seeds: []string{"http://existing.test/"},
		Nodes: []*discovery.Node{
			{NodeKey: rootKey, Kind: discovery.KindPage, URL: "http://existing.test/", Host: "existing.test", StatusCode: 200},
			{NodeKey: assetKey, Kind: discovery.KindAsset, URL: "http://existing.test/app.css", Host: "existing.test"},
		},
		Edges: []*discovery.Edge{{FromKey: rootKey, ToKey: assetKey, Kind: discovery.EdgeAsset}},
	}
	if _, err := db.SaveDiscoveryResult(proj.ID, "", first); err != nil {
		t.Fatal(err)
	}
	assetID := ""
	nodes, _, err := db.ListDiscoveryNodes(proj.ID, discovery.NodeFilter{Kind: discovery.KindAsset}, 0)
	if err != nil || len(nodes) != 1 {
		t.Fatalf("asset node = %v err=%v", nodes, err)
	}
	assetID = nodes[0].ID

	// The second result omits the earlier nodes from result.Nodes but still
	// references them by key and by direct node ID.
	nextKey := "url:http://existing.test/next"
	second := &discovery.Result{
		Seeds: []string{"http://existing.test/next"},
		Nodes: []*discovery.Node{
			{NodeKey: nextKey, Kind: discovery.KindPage, URL: "http://existing.test/next", Host: "existing.test", StatusCode: 200},
			{NodeKey: "url:http://existing.test/logo.png", Kind: discovery.KindAsset, URL: "http://existing.test/logo.png", Host: "existing.test"},
		},
		Edges: []*discovery.Edge{
			{FromKey: rootKey, ToKey: nextKey, Kind: discovery.EdgeLink},
			{FromKey: nextKey, ToNodeID: assetID, ToKey: assetKey, Kind: discovery.EdgeLink},
		},
	}
	if _, err := db.SaveDiscoveryResult(proj.ID, "", second); err != nil {
		t.Fatalf("save with pre-existing endpoints: %v", err)
	}
	edges, _, err := db.ListDiscoveryEdges(proj.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(edges) != 3 {
		t.Fatalf("edges = %d, want 3", len(edges))
	}
	foundCross := false
	for _, edge := range edges {
		if edge.FromKey == rootKey && edge.ToKey == nextKey && edge.Kind == discovery.EdgeLink {
			foundCross = true
		}
	}
	if !foundCross {
		t.Fatalf("cross-run edge missing: %+v", edges)
	}

	// A bad cross-result edge still rolls the whole save back.
	badKey := "url:http://existing.test/bad"
	bad := &discovery.Result{
		Nodes: []*discovery.Node{{NodeKey: badKey, Kind: discovery.KindPage, URL: "http://existing.test/bad", Host: "existing.test"}},
		Edges: []*discovery.Edge{{FromNodeID: "missing-node-id", ToKey: badKey, Kind: discovery.EdgeLink}},
	}
	if _, err := db.SaveDiscoveryResult(proj.ID, "", bad); err == nil {
		t.Fatal("edge referencing unknown direct node ID accepted")
	}
	allNodes, _, err := db.ListDiscoveryNodes(proj.ID, discovery.NodeFilter{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range allNodes {
		if n.NodeKey == badKey {
			t.Fatalf("failed save left node %s behind", badKey)
		}
	}
}

func TestDiscoverySaveHandlesLargeIncomingBatches(t *testing.T) {
	db := newCoverageTestDB(t)
	proj, err := db.CreateProject(&Project{Name: "Bulk"})
	if err != nil {
		t.Fatal(err)
	}
	const count = 450
	res := &discovery.Result{StartedAt: time.Now().UTC(), FinishedAt: time.Now().UTC()}
	rootKey := "url:http://bulk.test/"
	res.Nodes = append(res.Nodes, &discovery.Node{NodeKey: rootKey, Kind: discovery.KindPage, URL: "http://bulk.test/", Host: "bulk.test"})
	for i := 0; i < count-1; i++ {
		url := "http://bulk.test/item/" + string(rune('a'+i%26)) + "-" + itoaTest(i)
		key := "url:" + url
		res.Nodes = append(res.Nodes, &discovery.Node{NodeKey: key, Kind: discovery.KindPage, URL: url, Host: "bulk.test"})
		res.Edges = append(res.Edges, &discovery.Edge{FromKey: rootKey, ToKey: key, Kind: discovery.EdgeLink})
	}
	// Duplicate node and edge within one result must upsert rather than fail.
	res.Nodes = append(res.Nodes, &discovery.Node{NodeKey: rootKey, Kind: discovery.KindPage, URL: "http://bulk.test/", Host: "bulk.test", Title: "Updated"})
	res.Edges = append(res.Edges, &discovery.Edge{FromKey: rootKey, ToKey: res.Nodes[1].NodeKey, Kind: discovery.EdgeLink, Label: "dup"})
	if _, err := db.SaveDiscoveryResult(proj.ID, "", res); err != nil {
		t.Fatal(err)
	}
	nodes, _, err := db.ListDiscoveryNodes(proj.ID, discovery.NodeFilter{}, 1000)
	if err != nil {
		t.Fatal(err)
	}
	edges, _, err := db.ListDiscoveryEdges(proj.ID, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != count || len(edges) != count-1 {
		t.Fatalf("nodes=%d edges=%d, want %d/%d", len(nodes), len(edges), count, count-1)
	}
}

func itoaTest(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
