package jsanalyze

import (
	"encoding/json"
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
	if empty.Endpoints == nil || empty.QueryParameters == nil || empty.SourceMaps == nil || empty.SecretCandidates == nil {
		t.Fatalf("empty result slices must be non-nil: %+v", empty)
	}
	encoded, err := json.Marshal(empty)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"endpoints":[]`, `"query_parameters":[]`, `"source_maps":[]`, `"secret_candidates":[]`} {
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
	first := Analyze(Input{Body: []byte("fetch(\"/api/one?x=1\");\nconst s = { password: \"s3cr3t-value-123\" };")})
	second := Analyze(Input{Body: []byte("fetch(\"/api/two?y=2\");\n//# sourceMappingURL=app.js.map")})
	summary := MergeSummaries(first.Summary(), second.Summary())
	if summary.BlocksAnalyzed != 2 || summary.EndpointCount != 2 || summary.SecretCandidateCount != 1 {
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
	encoded, _ := json.Marshal(summary)
	if strings.Contains(string(encoded), "s3cr3t-value-123") {
		t.Fatalf("summary leaked secret value: %s", encoded)
	}
}
