package synthbench

import (
	"sort"
	"strings"

	"kestrel/internal/discovery"
)

// expectedSurface is the independently declared ground truth for one
// synthetic target. The fixture writes these items into its HTTP responses;
// the runner scores the real crawler output against them as sets of stable
// string units.
type expectedSurface struct {
	nodes  map[string]struct{}
	edges  map[string]struct{}
	titles map[string]string
}

func nodeUnit(n *discovery.Node) string {
	if n == nil {
		return ""
	}
	url := n.URL
	switch n.Kind {
	case discovery.KindEndpoint:
		method := strings.ToUpper(strings.TrimSpace(n.Method))
		if method == "" {
			method = "ANY"
		}
		return "endpoint|" + method + "|" + url
	case discovery.KindForm:
		method := strings.ToUpper(strings.TrimSpace(n.Method))
		if method == "" {
			method = "GET"
		}
		return "form|" + method + "|" + url + "|" + strings.Join(formFieldNames(n.Attributes), ",")
	default:
		return n.Kind + "|" + url
	}
}

func formFieldNames(attrs map[string]interface{}) []string {
	if attrs == nil {
		return nil
	}
	raw, ok := attrs["inputs"]
	if !ok || raw == nil {
		return nil
	}
	var names []string
	add := func(name string) {
		name = strings.TrimSpace(name)
		if name != "" {
			names = append(names, name)
		}
	}
	switch typed := raw.(type) {
	case []discovery.FormInput:
		for _, input := range typed {
			add(input.Name)
		}
	case []interface{}:
		for _, item := range typed {
			switch entry := item.(type) {
			case discovery.FormInput:
				add(entry.Name)
			case map[string]interface{}:
				if name, ok := entry["name"].(string); ok {
					add(name)
				}
			}
		}
	}
	sort.Strings(names)
	if len(names) == 0 {
		return names
	}
	deduped := names[:0]
	for _, name := range names {
		if len(deduped) == 0 || deduped[len(deduped)-1] != name {
			deduped = append(deduped, name)
		}
	}
	return deduped
}

func edgeUnit(from, to *discovery.Node, kind string) string {
	if from == nil || to == nil {
		return ""
	}
	return nodeUnit(from) + "|" + kind + "|" + nodeUnit(to)
}

// buildExpectations declares the expected node units, edge units and titles
// for every synthetic target plus the two origin-level discovery probes. It
// never calls the crawler to derive them.
func buildExpectations(origin string, targets int) (map[string]struct{}, map[string]struct{}, map[string]string, map[string]int) {
	expectedNodes := make(map[string]struct{})
	expectedEdges := make(map[string]struct{})
	titles := make(map[string]string)
	rootIDByURL := make(map[string]int, targets)

	addNode := func(unit string) string {
		expectedNodes[unit] = struct{}{}
		return unit
	}
	addEdge := func(fromUnit, toUnit, kind, fromURL, toURL string) {
		expectedEdges[fromUnit+"|"+kind+"|"+toUnit] = struct{}{}
	}

	for i := 0; i < targets; i++ {
		sid := targetID(i)
		base := origin + "/sites/" + sid
		indexURL := base + "/"
		aboutURL := base + "/about.html"
		teamURL := base + "/team.html"
		apiURL := base + "/api.json"
		scriptURL := base + "/app.js"
		assetURL := base + "/style.css"
		redirectURL := base + "/redirect"
		landingURL := base + "/landing.html"
		statusURL := base + "/status"
		dataURL := base + "/data"
		itemsURL := base + "/api/items"

		index := addNode("page|" + indexURL)
		about := addNode("page|" + aboutURL)
		team := addNode("page|" + teamURL)
		redirect := addNode("page|" + redirectURL)
		landing := addNode("page|" + landingURL)
		script := addNode("script|" + scriptURL)
		asset := addNode("asset|" + assetURL)
		api := addNode("api_spec|" + apiURL)
		form := addNode("form|POST|" + base + "/submit|password,username")
		status := addNode("endpoint|ANY|" + statusURL)
		data := addNode("endpoint|ANY|" + dataURL)
		itemsGET := addNode("endpoint|GET|" + itemsURL)
		itemsPOST := addNode("endpoint|POST|" + itemsURL)

		addEdge(index, about, discovery.EdgeLink, indexURL, aboutURL)
		addEdge(index, api, discovery.EdgeLink, indexURL, apiURL)
		addEdge(index, redirect, discovery.EdgeLink, indexURL, redirectURL)
		addEdge(index, script, discovery.EdgeScript, indexURL, scriptURL)
		addEdge(index, asset, discovery.EdgeAsset, indexURL, assetURL)
		addEdge(index, form, discovery.EdgeForm, indexURL, base+"/submit")
		addEdge(index, status, discovery.EdgeInlineScript, indexURL, statusURL)
		addEdge(about, team, discovery.EdgeLink, aboutURL, teamURL)
		addEdge(about, index, discovery.EdgeLink, aboutURL, indexURL)
		addEdge(script, data, discovery.EdgeScriptEndpoint, scriptURL, dataURL)
		addEdge(api, itemsGET, discovery.EdgeSpecEndpoint, apiURL, itemsURL)
		addEdge(api, itemsPOST, discovery.EdgeSpecEndpoint, apiURL, itemsURL)
		addEdge(redirect, landing, discovery.EdgeRedirect, redirectURL, landingURL)

		titles[indexURL] = "Synthetic Target " + sid
		titles[aboutURL] = "About Synthetic Target " + sid
		titles[teamURL] = "Team Synthetic Target " + sid
		titles[landingURL] = "Landing Synthetic Target " + sid
		rootIDByURL[indexURL] = i
	}

	robotsURL := origin + "/robots.txt"
	sitemapURL := origin + "/sitemap.xml"
	robots := addNode("robots|" + robotsURL)
	sitemap := addNode("sitemap|" + sitemapURL)
	addEdge(robots, sitemap, discovery.EdgeRobotsSitemap, robotsURL, sitemapURL)
	return expectedNodes, expectedEdges, titles, rootIDByURL
}
