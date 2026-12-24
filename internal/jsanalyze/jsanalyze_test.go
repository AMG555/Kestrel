package jsanalyze

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func endpointValues(result Result) map[string]Endpoint {
	out := make(map[string]Endpoint)
	for _, ep := range result.Endpoints {
		out[ep.Value] = ep
	}
	return out
}

func TestAnalyzeExtractsEndpointsParametersAndStripsSensitiveParts(t *testing.T) {
	script := strings.Join([]string{
		`const api = "https://user:pass@api.example.test:8443/v1/items?token=abc123&page=2#frag";`,
		"async function load(id) { return fetch(`/api/v2/users/${id}?expand=true&token=hidden`); }",
		`const stream = "wss://stream.example.test/socket?room=1";`,
		`const staticAsset = "/static/app.js";`,
		`const justRoot = "/";`,
		`const protocolRelative = "//cdn.example.test/app";`,
	}, "\n")

	result := Analyze(Input{Body: []byte(script)})
	byValue := endpointValues(result)

	api, ok := byValue["https://api.example.test:8443/v1/items"]
	if !ok {
		t.Fatalf("absolute endpoint missing: %+v", result.Endpoints)
	}
	if api.Kind != EndpointAbsoluteURL || api.Line != 1 {
		t.Fatalf("absolute endpoint = %+v", api)
	}
	if _, ok := byValue["/api/v2/users/${id}"]; !ok {
		t.Fatalf("template path missing: %+v", result.Endpoints)
	}
	stream, ok := byValue["wss://stream.example.test/socket"]
	if !ok || stream.Kind != EndpointWebSocketURL {
		t.Fatalf("websocket endpoint = %+v present=%v", stream, ok)
	}
	for _, leaked := range []string{"user:pass", "token=abc123", "#frag", "expand=true", "static/app.js", "cdn.example.test"} {
		for _, ep := range result.Endpoints {
			if strings.Contains(ep.Value, leaked) {
				t.Fatalf("endpoint %+v leaked %q", ep, leaked)
			}
		}
	}

	wantParams := []string{"expand", "page", "room", "token"}
	if !reflect.DeepEqual(result.QueryParameters, wantParams) {
		t.Fatalf("query parameters = %v, want %v", result.QueryParameters, wantParams)
	}
}

func TestAnalyzeExtractsSourceMapsWithoutFetching(t *testing.T) {
	script := "//# sourceMappingURL=app.js.map\n" +
		"//@ sourceMappingURL=https://cdn.example.test/app.js.map?token=secret\n" +
		"//# sourceMappingURL=data:application/json;base64,AAAA\n"
	result := Analyze(Input{Body: []byte(script)})
	if len(result.SourceMaps) != 2 {
		t.Fatalf("source maps = %+v", result.SourceMaps)
	}
	if result.SourceMaps[0].Value != "app.js.map" || result.SourceMaps[0].Line != 1 {
		t.Fatalf("first source map = %+v", result.SourceMaps[0])
	}
	if result.SourceMaps[1].Value != "https://cdn.example.test/app.js.map" || result.SourceMaps[1].Line != 2 {
		t.Fatalf("second source map = %+v", result.SourceMaps[1])
	}
}

func TestAnalyzeFindsSecretCandidatesAndNeverReturnsValues(t *testing.T) {
	awsKey := "AKIA" + "Q7Z2M4N6P8R0T2V4"
	githubToken := "ghp_" + strings.Repeat("a1B2", 9)
	jwt := "eyJ" + "hbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0." + "c2lnbmF0dXJlLXZhbHVl"
	genericSecret := "s3cr3t-value-987654"
	script := strings.Join([]string{
		`const awsKey = "` + awsKey + `";`,
		`const gh = "` + githubToken + `";`,
		`const tokenPayload = "` + jwt + `";`,
		`const config = { password: "` + genericSecret + `", apiKey: "your_api_key_here" };`,
		`const placeholder = { secret: "process.env.SECRET_VALUE" };`,
	}, "\n")

	result := Analyze(Input{Body: []byte(script)})
	patterns := map[string]SecretCandidate{}
	for _, c := range result.SecretCandidates {
		patterns[c.Pattern] = c
	}
	if _, ok := patterns["aws_access_key_id"]; !ok {
		t.Fatalf("aws candidate missing: %+v", result.SecretCandidates)
	}
	if _, ok := patterns["github_token"]; !ok {
		t.Fatalf("github candidate missing: %+v", result.SecretCandidates)
	}
	if c, ok := patterns["jwt"]; !ok || c.Confidence != ConfidenceMedium {
		t.Fatalf("jwt candidate = %+v", c)
	}
	generic, ok := patterns["generic_secret_assignment"]
	if !ok || generic.Confidence != ConfidenceLow || generic.Key != "password" || generic.Line != 4 {
		t.Fatalf("generic candidate = %+v", generic)
	}
	if len(result.SecretCandidates) != 4 {
		t.Fatalf("unexpected candidate count: %+v", result.SecretCandidates)
	}

	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	text := string(encoded)
	for _, secret := range []string{awsKey, githubToken, jwt, genericSecret} {
		if strings.Contains(text, secret) {
			t.Fatalf("result leaked secret value %q: %s", secret, text)
		}
	}
}

func TestAnalyzeEmptyInputAndDeterminism(t *testing.T) {
	empty := Analyze(Input{})
	if empty.Endpoints == nil || empty.QueryParameters == nil || empty.SourceMaps == nil || empty.SecretCandidates == nil || empty.DOMXSSLeads == nil {
		t.Fatalf("empty result slices must be non-nil: %+v", empty)
	}
	encoded, err := json.Marshal(empty)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"endpoints":[]`, `"query_parameters":[]`, `"source_maps":[]`, `"secret_candidates":[]`, `"dom_xss_leads":[]`} {
		if !strings.Contains(string(encoded), want) {
			t.Fatalf("empty result JSON missing %s: %s", want, encoded)
		}
	}

	input := Input{Body: []byte("const a = \"/z?b=2&a=1\";\nconst b = \"/a?c=3\";\n//# sourceMappingURL=z.map\n")}
	first := Analyze(input)
	second := Analyze(input)
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("Analyze is not deterministic:\nfirst=%+v\nsecond=%+v", first, second)
	}
	if first.Endpoints[0].Value != "/a" || first.Endpoints[1].Value != "/z" {
		t.Fatalf("endpoints not sorted: %+v", first.Endpoints)
	}
}

func TestAnalyzeTruncatesScriptAtByteCap(t *testing.T) {
	body := []byte(strings.Repeat("a", MaxScriptBytes) + ` fetch("/after-cap");`)
	result := Analyze(Input{Body: body})
	if !result.ScriptTruncated || result.ScriptScannedBytes != MaxScriptBytes {
		t.Fatalf("script truncation metadata = %+v", result)
	}
	if len(result.Endpoints) != 0 {
		t.Fatalf("endpoint after the cap should not be scanned: %+v", result.Endpoints)
	}
}

func TestSummaryAndMergeAreBoundedAndSecretFree(t *testing.T) {
	first := Analyze(Input{Body: []byte("fetch(\"/api/one?x=1\");\nconst s = { password: \"s3cr3t-value-123\" };\nel.innerHTML = location.hash;")})
	second := Analyze(Input{Body: []byte("fetch(\"/api/two?y=2\");\n//# sourceMappingURL=app.js.map\ndocument.write(location.search);")})
	summary := MergeSummaries(first.Summary(), second.Summary())
	if summary.BlocksAnalyzed != 2 || summary.EndpointCount != 2 || summary.SecretCandidateCount != 1 || summary.DOMXSSLeadCount != 2 {
		t.Fatalf("merged summary = %+v", summary)
	}
	if !reflect.DeepEqual(summary.QueryParameters, []string{"x", "y"}) {
		t.Fatalf("merged query parameters = %v", summary.QueryParameters)
	}
	if !reflect.DeepEqual(summary.SecretCandidatePatterns, []string{"generic_secret_assignment"}) {
		t.Fatalf("secret patterns = %v", summary.SecretCandidatePatterns)
	}
	if len(summary.SourceMaps) != 1 || summary.SourceMaps[0] != "app.js.map" {
		t.Fatalf("source maps = %v", summary.SourceMaps)
	}
	wantPairs := []string{"location.hash->innerHTML", "location.search->document.write"}
	if !reflect.DeepEqual(summary.DOMXSSPairs, wantPairs) {
		t.Fatalf("dom xss pairs = %v, want %v", summary.DOMXSSPairs, wantPairs)
	}
	encoded, _ := json.Marshal(summary)
	if strings.Contains(string(encoded), "s3cr3t-value-123") {
		t.Fatalf("summary leaked secret value: %s", encoded)
	}
}

func findDOMLead(result Result, sink, source string) (DOMXSSLead, bool) {
	for _, lead := range result.DOMXSSLeads {
		if lead.Sink == sink && lead.Source == source {
			return lead, true
		}
	}
	return DOMXSSLead{}, false
}

func TestAnalyzeDOMXSSDirectAndPropagatedFlows(t *testing.T) {
	script := strings.Join([]string{
		`const q = new URLSearchParams(location.search);`,
		`const raw = location.hash;`,
		`document.getElementById("out").innerHTML = "<b>" + location.hash;`,
		`const out = document.getElementById("safe");`,
		`out.textContent = raw;`,
		`out.innerHTML = "static";`,
		`out.innerHTML = q.get("q");`,
		`eval(raw);`,
		`document.write(location.hash);`,
		`const frame = document.getElementById("f");`,
		`frame.srcdoc = location.search;`,
		`frame.setAttribute("onload", raw);`,
		`// el.innerHTML = location.hash`,
		`if (out.innerHTML == raw) { console.log("compare"); }`,
	}, "\n")

	result := Analyze(Input{Body: []byte(script)})
	if len(result.DOMXSSLeads) != 6 {
		t.Fatalf("dom xss leads = %+v", result.DOMXSSLeads)
	}
	direct, ok := findDOMLead(result, "innerHTML", "location.hash")
	if !ok || direct.Confidence != ConfidenceHigh || direct.Line != 3 || direct.Via != "" {
		t.Fatalf("direct innerHTML lead = %+v present=%v", direct, ok)
	}
	propagated, ok := findDOMLead(result, "innerHTML", "location.search")
	if !ok || propagated.Confidence != ConfidenceMedium || propagated.Line != 7 || propagated.Via != "q" {
		t.Fatalf("propagated innerHTML lead = %+v present=%v", propagated, ok)
	}
	evalLead, ok := findDOMLead(result, "eval", "location.hash")
	if !ok || evalLead.Confidence != ConfidenceMedium || evalLead.Via != "raw" {
		t.Fatalf("eval lead = %+v present=%v", evalLead, ok)
	}
	writeLead, ok := findDOMLead(result, "document.write", "location.hash")
	if !ok || writeLead.Confidence != ConfidenceHigh || writeLead.Line != 9 {
		t.Fatalf("document.write lead = %+v present=%v", writeLead, ok)
	}
	srcdocLead, ok := findDOMLead(result, "srcdoc", "location.search")
	if !ok || srcdocLead.Confidence != ConfidenceMedium || srcdocLead.Line != 11 {
		t.Fatalf("srcdoc lead = %+v present=%v", srcdocLead, ok)
	}
	attrLead, ok := findDOMLead(result, "setAttribute", "location.hash")
	if !ok || attrLead.Confidence != ConfidenceLow || attrLead.Via != "raw" {
		t.Fatalf("setAttribute lead = %+v present=%v", attrLead, ok)
	}
	for _, lead := range result.DOMXSSLeads {
		if lead.Line == 5 || lead.Line == 6 || lead.Line == 13 || lead.Line == 14 {
			t.Fatalf("unexpected lead on safe/comment/compare line: %+v", lead)
		}
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "<b>") || strings.Contains(string(encoded), "static") {
		t.Fatalf("dom xss lead output leaked source excerpt: %s", encoded)
	}
}

func TestAnalyzeDOMXSSClearsTaintAndCapsLeads(t *testing.T) {
	cleared := Analyze(Input{Body: []byte("let x = location.hash;\nx = \"safe\";\nout.innerHTML = x;")})
	if len(cleared.DOMXSSLeads) != 0 {
		t.Fatalf("cleared taint produced leads: %+v", cleared.DOMXSSLeads)
	}

	var lines []string
	for i := 0; i < maxDOMXSSLeads+10; i++ {
		lines = append(lines, "el.innerHTML = location.hash;")
	}
	capped := Analyze(Input{Body: []byte(strings.Join(lines, "\n"))})
	if len(capped.DOMXSSLeads) != maxDOMXSSLeads || !capped.Truncated {
		t.Fatalf("dom xss cap = %d truncated=%v", len(capped.DOMXSSLeads), capped.Truncated)
	}
	if capped.DOMXSSLeads[0].Line != 1 || capped.DOMXSSLeads[len(capped.DOMXSSLeads)-1].Line != maxDOMXSSLeads {
		t.Fatalf("dom xss leads not sorted/bounded: first=%+v last=%+v", capped.DOMXSSLeads[0], capped.DOMXSSLeads[len(capped.DOMXSSLeads)-1])
	}

	var variableLines []string
	for i := 0; i < maxDOMXSSVariables+5; i++ {
		variableLines = append(variableLines, fmt.Sprintf("v%d = location.hash;", i))
	}
	variableLines = append(variableLines, "eval(v0);", fmt.Sprintf("eval(v%d);", maxDOMXSSVariables+1))
	variableCapped := Analyze(Input{Body: []byte(strings.Join(variableLines, "\n"))})
	if !variableCapped.Truncated {
		t.Fatalf("variable map cap did not set truncation: %+v", variableCapped.DOMXSSLeads)
	}
	if _, ok := findDOMLead(variableCapped, "eval", "location.hash"); !ok {
		t.Fatalf("tracked variable lead missing after cap: %+v", variableCapped.DOMXSSLeads)
	}
	if len(variableCapped.DOMXSSLeads) != 1 || variableCapped.DOMXSSLeads[0].Via != "v0" {
		t.Fatalf("capped variable map kept untracked identifier: %+v", variableCapped.DOMXSSLeads)
	}

	longName := "x" + strings.Repeat("a", maxDOMXSSIdentifierLen+20)
	longScript := longName + " = location.hash;\neval(" + longName + ");"
	longResult := Analyze(Input{Body: []byte(longScript)})
	if len(longResult.DOMXSSLeads) != 0 {
		t.Fatalf("overlong identifier was tracked/reported: %+v", longResult.DOMXSSLeads)
	}
}
