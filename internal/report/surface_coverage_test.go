package report

import (
	"strings"
	"testing"
	"time"

	"kestrel/internal/database"
	"kestrel/internal/mcp"
)

func TestSurfaceCoverageCountsDeclaredHostAsTested(t *testing.T) {
	project := &database.Project{ScopeJSON: `{"targets":["https://app.example.test"]}`}
	execs := []*mcp.ToolExecution{{
		Arguments: map[string]interface{}{"url": "https://APP.example.test:443/login"},
		StartTime: time.Now(),
	}}
	vulns := []*database.Vulnerability{{Title: "x", Target: "https://app.example.test/api/login", Severity: "high"}}

	cov := BuildSurfaceCoverage(project, nil, execs, vulns)
	if cov.Declared != 1 || cov.DeclaredTested != 1 {
		t.Fatalf("declared/tested = %d/%d, want 1/1", cov.Declared, cov.DeclaredTested)
	}
	if len(cov.Entries) != 1 {
		t.Fatalf("entries = %d, want 1", len(cov.Entries))
	}
	e := cov.Entries[0]
	if e.Host != "app.example.test" {
		t.Errorf("host = %q, want app.example.test", e.Host)
	}
	if e.Executions != 1 || e.Findings != 1 || e.State() != "tested" {
		t.Errorf("entry = %+v state=%q, want one execution, one finding, tested", e, e.State())
	}
	if !strings.Contains(cov.Summary(), "1 of 1") {
		t.Errorf("summary = %q, want the declared denominator", cov.Summary())
	}
}

func TestSurfaceCoverageAcceptsScopeFileAliases(t *testing.T) {
	project := &database.Project{ScopeJSON: `{"in_scope":["https://alias.example.test"],"out_of_scope":["*.gov"]}`}
	cov := BuildSurfaceCoverage(project, nil, nil, nil)
	if cov.Declared != 1 || len(cov.Entries) != 1 || cov.Entries[0].Host != "alias.example.test" {
		t.Fatalf("alias scope declared hosts = %+v, want alias.example.test", cov.Entries)
	}
}

func TestSurfaceCoverageIgnoresBlockedExecutions(t *testing.T) {
	project := &database.Project{ScopeJSON: `{"targets":["https://app.example.test"]}`}
	execs := []*mcp.ToolExecution{{
		Arguments: map[string]interface{}{"url": "https://outside.example.test/"},
		Status:    mcp.ToolExecutionStatusBlocked,
		StartTime: time.Now(),
	}}
	cov := BuildSurfaceCoverage(project, nil, execs, nil)
	if cov.Declared != 1 || cov.DeclaredTested != 0 {
		t.Fatalf("declared/tested = %d/%d, want 1/0", cov.Declared, cov.DeclaredTested)
	}
	for _, e := range cov.Entries {
		if e.Host == "outside.example.test" {
			t.Fatalf("blocked out-of-scope host entered coverage ledger: %+v", e)
		}
	}
	if cov.Entries[0].State() != "untested" {
		t.Errorf("declared host state = %q, want untested", cov.Entries[0].State())
	}
}

func TestSurfaceCoverageLeavesUntestedDeclaredHostVisible(t *testing.T) {
	project := &database.Project{ScopeJSON: `{"targets":["https://tested.example.test","https://silent.example.test"]}`}
	execs := []*mcp.ToolExecution{{Arguments: map[string]interface{}{"url": "https://tested.example.test/"}}}

	cov := BuildSurfaceCoverage(project, nil, execs, nil)
	if cov.Declared != 2 || cov.DeclaredTested != 1 {
		t.Fatalf("declared/tested = %d/%d, want 2/1", cov.Declared, cov.DeclaredTested)
	}
	if len(cov.Entries) != 2 {
		t.Fatalf("entries = %d, want 2", len(cov.Entries))
	}
	if cov.Entries[0].Host != "silent.example.test" || cov.Entries[0].State() != "untested" {
		t.Errorf("first entry = %+v, want the untested declared host first", cov.Entries[0])
	}
	if !strings.Contains(cov.Summary(), "50%") {
		t.Errorf("summary = %q, want 50%%", cov.Summary())
	}
}

func TestSurfaceCoverageDoesNotCountAFindingWithoutAnExecutionAsTested(t *testing.T) {
	// A finding can be recorded by hand or seeded from an earlier engagement.
	// The claim is kept, but only a recorded execution proves the host was
	// exercised, so the denominator must not absorb it.
	project := &database.Project{ScopeJSON: `{"targets":["https://app.example.test","https://seeded.example.test"]}`}
	vulns := []*database.Vulnerability{{Title: "x", Target: "https://seeded.example.test/login", Severity: "high"}}

	cov := BuildSurfaceCoverage(project, nil, nil, vulns)
	if cov.Declared != 2 || cov.DeclaredTested != 0 {
		t.Fatalf("declared/tested = %d/%d, want 2/0", cov.Declared, cov.DeclaredTested)
	}
	if len(cov.Entries) != 2 {
		t.Fatalf("entries = %d, want 2", len(cov.Entries))
	}
	if cov.Entries[0].Host != "app.example.test" || cov.Entries[0].State() != "untested" {
		t.Errorf("first entry = %+v, want the untested host first", cov.Entries[0])
	}
	if cov.Entries[1].State() != "finding only" {
		t.Errorf("second entry = %+v, want finding only", cov.Entries[1])
	}
	if !strings.Contains(cov.Summary(), "0 of 2") {
		t.Errorf("summary = %q, want 0 of 2", cov.Summary())
	}
}

func TestSurfaceCoverageIgnoresWildcardsAndCountsAssets(t *testing.T) {
	project := &database.Project{ScopeJSON: `{"targets":["*.example.test","https://api.example.test"]}`}
	assets := []*database.Asset{{Host: "cdn.example.test"}, {Domain: "static.example.test"}}

	cov := BuildSurfaceCoverage(project, assets, nil, nil)
	if cov.Declared != 1 {
		t.Fatalf("declared = %d, want 1 (the wildcard is not a host)", cov.Declared)
	}
	found := map[string]string{}
	for _, e := range cov.Entries {
		found[e.Host] = e.State()
	}
	if found["api.example.test"] != "untested" {
		t.Errorf("api.example.test state = %q, want untested", found["api.example.test"])
	}
	if found["cdn.example.test"] != "discovered" || found["static.example.test"] != "discovered" {
		t.Errorf("asset hosts not discovered: %v", found)
	}
}

func TestSurfaceCoverageReadsHostsFromShellCommands(t *testing.T) {
	// A worker that has no HTTP tool reaches the target through a shell
	// command. The executor records the command line, not a URL field.
	project := &database.Project{ScopeJSON: `{"targets":["https://app.example.test"]}`}
	execs := []*mcp.ToolExecution{
		{Arguments: map[string]interface{}{"command": "curl -sk https://app.example.test/login | head -20"}},
		{Arguments: map[string]interface{}{"command": "wget -qO- https://app.example.test/api/Users"}},
	}
	cov := BuildSurfaceCoverage(project, nil, execs, nil)
	if cov.Declared != 1 || cov.DeclaredTested != 1 {
		t.Fatalf("declared/tested = %d/%d, want 1/1", cov.Declared, cov.DeclaredTested)
	}
	if cov.Entries[0].Executions != 2 {
		t.Errorf("executions = %d, want 2 (one per command)", cov.Entries[0].Executions)
	}
	if cov.Entries[0].State() != "tested" {
		t.Errorf("state = %q, want tested", cov.Entries[0].State())
	}

	// A payload that merely contains a URL is not a visit.
	payloadExecs := []*mcp.ToolExecution{
		{Arguments: map[string]interface{}{"payload": `<img src="https://evil.example.test/x">`}},
	}
	if cov := BuildSurfaceCoverage(project, nil, payloadExecs, nil); cov.DeclaredTested != 0 {
		t.Errorf("declared tested = %d, want 0: a payload URL is not a visit", cov.DeclaredTested)
	}

	// A URL inside the arguments of a fetch command is data, not a destination.
	quoted := []*mcp.ToolExecution{
		{Arguments: map[string]interface{}{"command": `curl -sk 'https://app.example.test/search?q=<img src="https://evil.example.test/x">'`}},
		{Arguments: map[string]interface{}{"command": `curl -X POST -d '{"callback":"https://evil.example.test/hook"}' https://app.example.test/api`}},
	}
	cov = BuildSurfaceCoverage(project, nil, quoted, nil)
	for _, e := range cov.Entries {
		if e.Host == "evil.example.test" {
			t.Errorf("payload URL counted as a visited host: %+v", e)
		}
	}
	if cov.Entries[0].Host != "app.example.test" || cov.Entries[0].Executions != 2 {
		t.Errorf("entries = %+v, want app.example.test with 2 executions", cov.Entries)
	}
	if len(cov.Entries) != 1 {
		t.Errorf("entries = %d, want only the target: %+v", len(cov.Entries), cov.Entries)
	}
}

func TestSurfaceCoverageIgnoresHostnamesInHeadersQueryAndRecords(t *testing.T) {
	// A real run sent X-Forwarded-For: 127.0.0.1, Origin: https://evil.com,
	// and a query parameter host=127.0.0.1 to the in-scope target. None of
	// those is a destination; the ledger must not invent hosts for them.
	project := &database.Project{ScopeJSON: `{"targets":["https://app.example.test"]}`}
	execs := []*mcp.ToolExecution{
		{Arguments: map[string]interface{}{
			"url":     "https://app.example.test/",
			"headers": map[string]interface{}{"X-Forwarded-For": "127.0.0.1", "Origin": "https://evil.com"},
		}},
		{Arguments: map[string]interface{}{"url": "https://app.example.test/cmd?host=127.0.0.1;%20id"}},
		{Arguments: map[string]interface{}{"url": "https://app.example.test/next", "body": "callback=https://evil.com/hook"}},
		{ToolName: "record_vulnerability", Arguments: map[string]interface{}{
			"target": "https://app.example.test/api/login", "evidence": "https://unvisited.example.test/leak",
		}},
	}
	cov := BuildSurfaceCoverage(project, nil, execs, nil)
	if cov.Declared != 1 || cov.DeclaredTested != 1 {
		t.Fatalf("declared/tested = %d/%d, want 1/1", cov.Declared, cov.DeclaredTested)
	}
	for _, e := range cov.Entries {
		if e.Host != "app.example.test" {
			t.Errorf("invented host %q in coverage entries: %+v", e.Host, cov.Entries)
		}
	}
	if cov.Entries[0].Executions != 3 {
		t.Errorf("executions = %d, want 3 probe calls (record_vulnerability is not a probe)", cov.Entries[0].Executions)
	}
}

func TestSurfaceCoverageRendersInMarkdown(t *testing.T) {
	doc := BuildDocument(BuildInput{
		Project: &database.Project{ID: "p1", Name: "Demo", ScopeJSON: `{"targets":["https://app.example.test","https://silent.example.test"]}`},
		ToolExecutions: []*mcp.ToolExecution{{
			Arguments: map[string]interface{}{"url": "https://app.example.test/"},
		}},
	})
	md := RenderMarkdownDocument(doc)
	if !strings.Contains(md, "### Surface Coverage") {
		t.Fatalf("markdown has no surface coverage section:\n%s", md)
	}
	if !strings.Contains(md, "| `silent.example.test` | Yes | 0 | 0 | `untested` |") {
		t.Errorf("markdown did not show the untested declared host:\n%s", md)
	}
	if !strings.Contains(md, "1 of 2 declared target host(s)") {
		t.Errorf("markdown summary is missing the denominator:\n%s", md)
	}
}

func TestHostFromTarget(t *testing.T) {
	cases := map[string]string{
		"https://App.Example.Test:8443/x?y=1": "app.example.test",
		"app.example.test":                    "app.example.test",
		"app.example.test/path":               "app.example.test",
		"*.example.test":                      "",
		"10.0.0.0/8":                          "",
		"":                                    "",
	}
	for in, want := range cases {
		if got := hostFromTarget(in); got != want {
			t.Errorf("hostFromTarget(%q) = %q, want %q", in, got, want)
		}
	}
}
