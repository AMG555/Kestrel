package apispec

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

const postman21Schema = "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"

func TestParsePostmanCollectionV21OperationsAndMetadata(t *testing.T) {
	doc := `{
  "info": {
    "name": "  Pet   Store  Collection ",
    "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json",
    "version": {"major": 2, "minor": 1, "patch": 0}
  },
  "auth": {"type": "bearer"},
  "variable": [
    {"key": "baseUrl", "value": "https://postman-user:postman-pass@api.example.test/v1"},
    {"key": "scheme", "value": "https"},
    {"key": "host", "value": "health.example.test"}
  ],
  "item": [
    {
      "name": "Pets",
      "item": [
        {
          "name": "Get pet",
          "request": {
            "method": "GET",
            "header": [{"key": "Accept", "value": "application/json"}],
            "url": {
              "raw": "{{baseUrl}}/pets/:petId?verbose=true&api_key=query-secret&debug=1",
              "host": ["{{baseUrl}}"],
              "path": ["pets", ":petId"],
              "query": [
                {"key": "verbose", "value": "true"},
                {"key": "api_key", "value": "query-secret"},
                {"key": "debug", "value": "1", "disabled": true}
              ]
            }
          }
        },
        {
          "name": "Create pet",
          "request": {
            "method": "POST",
            "header": [
              {"key": "Content-Type", "value": "application/json; charset=utf-8"},
              {"key": "Authorization", "value": "Bearer header-secret"}
            ],
            "body": {
              "mode": "raw",
              "raw": "{\"password\":\"body-secret\"}",
              "options": {"raw": {"language": "json"}}
            },
            "url": "{{baseUrl}}/pets?notify=true"
          }
        },
        {
          "name": "Upload file",
          "request": {
            "method": "POST",
            "body": {
              "mode": "formdata",
              "formdata": [
                {"key": "file", "type": "file", "src": "/tmp/ignored"},
                {"key": "note", "type": "text", "disabled": true}
              ]
            },
            "url": {"raw": "{{baseUrl}}/upload", "host": ["{{baseUrl}}"], "path": ["upload"]}
          }
        }
      ]
    },
    {
      "name": "Admin",
      "item": [
        {
          "name": "Delete pet",
          "auth": {"type": "noauth"},
          "request": {
            "method": "DELETE",
            "url": {"protocol": "https", "host": ["api", "example", "test"], "path": ["pets", "{{petId}}"]}
          }
        }
      ]
    },
    {
      "name": "Health",
      "item": [
        {
          "name": "Health check",
          "request": {"method": "GET", "url": "{{scheme}}://{{host}}/health"}
        }
      ]
    },
    {
      "name": "Ping",
      "item": [
        {"name": "Ping", "request": "{{baseUrl}}/ping"}
      ]
    },
    {
      "name": "",
      "item": [
        {
          "name": "",
          "request": {
            "method": "GET",
            "description": {"content": "  Fallback   summary  ", "type": "text/plain"},
            "url": "{{baseUrl}}/described"
          }
        }
      ]
    }
  ]
}`
	spec, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if spec.Format != FormatPostman21 {
		t.Fatalf("format = %q, want %q", spec.Format, FormatPostman21)
	}
	if spec.Title != "Pet Store Collection" || spec.Version != "2.1.0" {
		t.Fatalf("info = title %q version %q", spec.Title, spec.Version)
	}
	wantBases := []string{
		"https://api.example.test/v1",
		"https://api.example.test",
		"https://health.example.test",
	}
	if len(spec.BaseURLs) != len(wantBases) {
		t.Fatalf("base URLs = %v, want %v", spec.BaseURLs, wantBases)
	}
	for i := range wantBases {
		if spec.BaseURLs[i] != wantBases[i] {
			t.Fatalf("base URL[%d] = %q, want %q", i, spec.BaseURLs[i], wantBases[i])
		}
	}
	if len(spec.Unresolved) != 0 || spec.Truncated {
		t.Fatalf("unexpected unresolved/truncated: %v / %v", spec.Unresolved, spec.Truncated)
	}
	wantOrder := []string{
		"GET /described",
		"GET /health",
		"POST /pets",
		"GET /pets/{petId}",
		"DELETE /pets/{petId}",
		"GET /ping",
		"POST /upload",
	}
	if len(spec.Operations) != len(wantOrder) {
		t.Fatalf("operations = %d (%+v), want %d", len(spec.Operations), spec.Operations, len(wantOrder))
	}
	for i, want := range wantOrder {
		if got := spec.Operations[i].Key(); got != want {
			t.Fatalf("operation[%d] = %q, want %q", i, got, want)
		}
	}

	getPet := findPostmanOperation(t, spec, "GET /pets/{petId}")
	if getPet.Summary != "Get pet" || len(getPet.Tags) != 1 || getPet.Tags[0] != "Pets" {
		t.Fatalf("GET /pets/{petId} metadata = %+v", getPet)
	}
	if !getPet.AuthRequired || len(getPet.SecuritySchemes) != 1 || getPet.SecuritySchemes[0] != "bearer" {
		t.Fatalf("GET /pets/{petId} auth = %+v", getPet)
	}
	wantParams := []Parameter{
		{Name: "petId", In: "path", Required: true, Type: "string"},
		{Name: "verbose", In: "query", Type: "string"},
		{Name: "api_key", In: "query", Type: "string"},
	}
	if fmt.Sprintf("%+v", getPet.Parameters) != fmt.Sprintf("%+v", wantParams) {
		t.Fatalf("GET /pets/{petId} parameters = %+v, want %+v", getPet.Parameters, wantParams)
	}

	createPet := findPostmanOperation(t, spec, "POST /pets")
	if len(createPet.Parameters) != 1 || createPet.Parameters[0].Name != "notify" || createPet.Parameters[0].In != "query" {
		t.Fatalf("POST /pets parameters = %+v", createPet.Parameters)
	}
	if len(createPet.RequestContentTypes) != 1 || createPet.RequestContentTypes[0] != "application/json; charset=utf-8" {
		t.Fatalf("POST /pets content types = %v", createPet.RequestContentTypes)
	}

	del := findPostmanOperation(t, spec, "DELETE /pets/{petId}")
	if del.AuthRequired || len(del.SecuritySchemes) != 0 {
		t.Fatalf("explicit noauth not respected: %+v", del)
	}
	if len(del.Tags) != 1 || del.Tags[0] != "Admin" {
		t.Fatalf("DELETE /pets/{petId} tags = %v", del.Tags)
	}
	if len(del.Parameters) != 1 || del.Parameters[0].Name != "petId" || del.Parameters[0].In != "path" || !del.Parameters[0].Required {
		t.Fatalf("DELETE /pets/{petId} path parameter not normalized: %+v", del.Parameters)
	}

	upload := findPostmanOperation(t, spec, "POST /upload")
	if len(upload.RequestContentTypes) != 1 || upload.RequestContentTypes[0] != "multipart/form-data" {
		t.Fatalf("POST /upload content types = %v", upload.RequestContentTypes)
	}
	if len(upload.Parameters) != 1 || upload.Parameters[0].Name != "file" || upload.Parameters[0].In != "formdata" || upload.Parameters[0].Type != "file" {
		t.Fatalf("POST /upload parameters = %+v", upload.Parameters)
	}
	if findPostmanOperation(t, spec, "GET /ping").Summary != "Ping" {
		t.Fatal("string request URL item summary missing")
	}
	described := findPostmanOperation(t, spec, "GET /described")
	if described.Summary != "Fallback summary" {
		t.Fatalf("description fallback summary = %q", described.Summary)
	}

	// Raw request bodies, header/query values, variable values and credentials
	// must never leak into the parsed metadata.
	encoded, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	text := string(encoded)
	for _, secret := range []string{"postman-user", "postman-pass", "query-secret", "body-secret", "header-secret", "/tmp/ignored"} {
		if strings.Contains(text, secret) {
			t.Fatalf("parsed Postman metadata leaked %q: %s", secret, text)
		}
	}
}

func TestParsePostmanUnresolvedBasesAndCredentialsAreSanitized(t *testing.T) {
	doc := `{
  "info": {"name": "Partial", "schema": "` + postman21Schema + `"},
  "variable": [{"key": "subdomain", "value": ""}],
  "item": [
    {"name": "Undefined base", "request": {"method": "GET", "url": "{{baseUrl}}/pets"}},
    {"name": "Unresolved host", "request": {"method": "GET", "url": "https://user:sec@retpass@{{subdomain}}.example.test/v1/items?token=querysecret"}},
    {"name": "Structured port", "request": {"method": "GET", "url": {"protocol": "https", "host": ["api", "example", "test"], "port": "8443", "path": ["v1", "orders"]}}},
    {"name": "Structured unresolved", "request": {"method": "GET", "url": {"protocol": "https", "host": ["{{tenant}}"], "path": ["t", "items"]}}}
  ]
}`
	spec, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if len(spec.BaseURLs) != 1 || spec.BaseURLs[0] != "https://api.example.test:8443" {
		t.Fatalf("base URLs = %v, want only the resolvable structured host", spec.BaseURLs)
	}
	wantUnresolved := []string{
		"{{baseUrl}}",
		"https://{{subdomain}}.example.test",
		"https://{{tenant}}",
	}
	if len(spec.Unresolved) != len(wantUnresolved) {
		t.Fatalf("unresolved = %v, want %v", spec.Unresolved, wantUnresolved)
	}
	for i := range wantUnresolved {
		if spec.Unresolved[i] != wantUnresolved[i] {
			t.Fatalf("unresolved[%d] = %q, want %q", i, spec.Unresolved[i], wantUnresolved[i])
		}
	}
	if len(spec.Operations) != 4 {
		t.Fatalf("operations = %+v, want all four declared requests", spec.Operations)
	}
	for _, key := range []string{"GET /pets", "GET /v1/items", "GET /v1/orders", "GET /t/items"} {
		findPostmanOperation(t, spec, key)
	}
	items := findPostmanOperation(t, spec, "GET /v1/items")
	if len(items.Parameters) != 1 || items.Parameters[0].Name != "token" || items.Parameters[0].In != "query" {
		t.Fatalf("query parameter names not extracted from raw URL: %+v", items.Parameters)
	}
	encoded, _ := json.Marshal(spec)
	for _, secret := range []string{"secretpass", "retpass", "querysecret", "user:"} {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("unresolved metadata leaked %q: %s", secret, encoded)
		}
	}
}

func TestParsePostmanRejectsUnsupportedSchemaAndNonPostmanJSON(t *testing.T) {
	for _, schema := range []string{
		"https://schema.getpostman.com/json/collection/v2.0.0/collection.json",
		"https://schema.getpostman.com/json/collection/v1.0.0/collection.json",
		"/collection/v2.1.0/collection.json",
	} {
		doc := `{"info":{"name":"Old","schema":"` + schema + `"},"item":[]}`
		if _, err := Parse([]byte(doc)); err == nil || !strings.Contains(err.Error(), "unsupported Postman collection schema") || !strings.Contains(err.Error(), "v2.1") {
			t.Fatalf("schema %q: err = %v, want explicit unsupported-version error", schema, err)
		}
	}
	if _, err := Parse([]byte(`{"info":{"schema":"` + postman21Schema + `"},"item":[]}`)); err == nil || !strings.Contains(err.Error(), "info.name is required") {
		t.Fatalf("missing name err = %v", err)
	}
	if _, err := Parse([]byte(`{"info":{"name":"Not a spec"},"item":[]}`)); err == nil || !strings.Contains(err.Error(), "not an OpenAPI") {
		t.Fatalf("non-Postman JSON err = %v", err)
	}
	if _, err := Parse([]byte(`{"info":{"name":"Bad item","schema":"` + postman21Schema + `"},"item":[{"name":"Bad","request":{"method":"GET","url":123}}]}`)); err == nil || !strings.Contains(err.Error(), "parse Postman collection") {
		t.Fatalf("malformed request URL err = %v", err)
	}
	for _, schema := range []string{
		"https://schema.getpostman.com/json/collection/v2.1.0/collection.json",
		"http://schema.getpostman.com/json/collection/v2.1.0/collection.json/",
		"HTTPS://EXAMPLE.TEST/collection/v2.1.0/collection.json",
	} {
		if !isPostman21Schema(schema) {
			t.Fatalf("isPostman21Schema(%q) = false, want true", schema)
		}
	}
	for _, schema := range []string{
		"",
		"ftp://schema.getpostman.com/json/collection/v2.1.0/collection.json",
		"/json/collection/v2.1.0/collection.json",
		"https://schema.getpostman.com/json/collection/v2.0.0/collection.json",
	} {
		if isPostman21Schema(schema) {
			t.Fatalf("isPostman21Schema(%q) = true, want false", schema)
		}
	}
}

func TestParsePostmanBoundsTruncationAndDeduplication(t *testing.T) {
	// Operation limit.
	doc := `{
  "info": {"name": "Limited", "schema": "` + postman21Schema + `"},
  "item": [
    {"name": "A", "request": {"method": "GET", "url": "https://api.example.test/a"}},
    {"name": "B", "request": {"method": "GET", "url": "https://api.example.test/b"}}
  ]
}`
	limited, err := ParseWithLimit([]byte(doc), 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(limited.Operations) != 1 || limited.Operations[0].Key() != "GET /a" || !limited.Truncated {
		t.Fatalf("limited parse = %+v", limited)
	}

	// Duplicate keys, unsupported methods, missing URLs, parameter cap and the
	// collection variable cap all disclose truncation instead of guessing.
	variables := make([]any, 0, maxPostmanVariables+1)
	variables = append(variables, map[string]any{"key": "baseUrl", "value": "https://api.example.test"})
	for i := 0; i < maxPostmanVariables; i++ {
		variables = append(variables, map[string]any{"key": fmt.Sprintf("v%d", i), "value": "x"})
	}
	pathParts := []string{"many"}
	for i := 0; i < 30; i++ {
		pathParts = append(pathParts, fmt.Sprintf("{%s}", fmt.Sprintf("p%02d", i)))
	}
	path := "/" + strings.Join(pathParts, "/")
	queryParts := make([]string, 0, 30)
	for i := 0; i < 30; i++ {
		queryParts = append(queryParts, fmt.Sprintf("q%02d=1", i))
	}
	manyURL := "{{baseUrl}}" + path + "?" + strings.Join(queryParts, "&")
	collection := map[string]any{
		"info":     map[string]any{"name": "Bounds", "schema": postman21Schema},
		"variable": variables,
		"item": []any{
			map[string]any{"name": "Good", "request": map[string]any{"method": "GET", "url": "{{baseUrl}}/ok"}},
			map[string]any{"name": "Duplicate", "request": map[string]any{"method": "GET", "url": "{{baseUrl}}/ok"}},
			map[string]any{"name": "Bad method", "request": map[string]any{"method": "CONNECT", "url": "{{baseUrl}}/bad"}},
			map[string]any{"name": "No URL", "request": map[string]any{"method": "GET"}},
			map[string]any{"name": "Many params", "request": map[string]any{"method": "POST", "url": manyURL}},
		},
	}
	raw, err := json.Marshal(collection)
	if err != nil {
		t.Fatal(err)
	}
	bounded, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !bounded.Truncated {
		t.Fatalf("bounds did not disclose truncation: %+v", bounded)
	}
	if len(bounded.Operations) != 2 {
		t.Fatalf("operations = %+v, want only Good and Many params", bounded.Operations)
	}
	many := findPostmanOperation(t, bounded, "POST "+path)
	if len(many.Parameters) != maxParametersPerOp {
		t.Fatalf("many params = %d, want cap %d", len(many.Parameters), maxParametersPerOp)
	}
	if len(bounded.BaseURLs) != 1 || bounded.BaseURLs[0] != "https://api.example.test" {
		t.Fatalf("base URL not resolved before variable cap: %v", bounded.BaseURLs)
	}

	// Folder nesting beyond the depth bound is skipped and disclosed while
	// shallower requests in the same collection still parse.
	deep := map[string]any{"name": "Deep leaf", "request": map[string]any{"method": "GET", "url": "https://api.example.test/deep"}}
	for i := 0; i <= maxPostmanFolderDepth; i++ {
		deep = map[string]any{"name": fmt.Sprintf("Depth %d", i), "item": []any{deep}}
	}
	depthCollection := map[string]any{
		"info": map[string]any{"name": "Deep", "schema": postman21Schema},
		"item": []any{
			map[string]any{"name": "Shallow", "request": map[string]any{"method": "GET", "url": "https://api.example.test/shallow"}},
			deep,
		},
	}
	raw, err = json.Marshal(depthCollection)
	if err != nil {
		t.Fatal(err)
	}
	depthSpec, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !depthSpec.Truncated {
		t.Fatal("excessive folder depth did not set truncated")
	}
	if len(depthSpec.Operations) != 1 || depthSpec.Operations[0].Key() != "GET /shallow" {
		t.Fatalf("deep collection operations = %+v, want only shallow request", depthSpec.Operations)
	}
}

func TestPostmanInventoryIntegratesWithReviewAndPlan(t *testing.T) {
	doc := `{
  "info": {"name": "Review API", "schema": "` + postman21Schema + `", "version": "1.0"},
  "variable": [{"key": "baseUrl", "value": "http://api.example.test"}],
  "item": [
    {
      "name": "Submit",
      "request": {
        "method": "POST",
        "auth": {"type": "noauth"},
        "header": [{"key": "Content-Type", "value": "application/xml"}],
        "body": {"mode": "raw", "raw": "<root/>"},
        "url": {
          "raw": "{{baseUrl}}/submit?api_key=value",
          "host": ["{{baseUrl}}"],
          "path": ["submit"],
          "query": [{"key": "api_key", "value": "value"}]
        }
      }
    },
    {"name": "Get item", "request": {"method": "GET", "url": "{{baseUrl}}/items/:id"}},
    {
      "name": "Upload",
      "request": {
        "method": "POST",
        "url": "{{baseUrl}}/upload",
        "body": {"mode": "formdata", "formdata": [{"key": "file", "type": "file"}]}
      }
    }
  ]
}`
	spec, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	inv := &Inventory{
		ID:             "inv-postman",
		Source:         "collection.postman_collection.json",
		Format:         spec.Format,
		SpecSHA256:     strings.Repeat("a", 64),
		Title:          spec.Title,
		Version:        spec.Version,
		BaseURLs:       spec.BaseURLs,
		Unresolved:     spec.Unresolved,
		Operations:     spec.Operations,
		OperationCount: len(spec.Operations),
		Truncated:      spec.Truncated,
	}
	obs := ReviewInventory(inv)
	seenRules := make(map[string]int)
	for _, o := range obs {
		seenRules[o.Rule]++
	}
	for _, rule := range []string{
		ReviewRuleInsecureBaseURL,
		ReviewRuleAuthNotRequired,
		ReviewRuleCredentialQueryParam,
		ReviewRuleXMLRequestContent,
	} {
		if seenRules[rule] == 0 {
			t.Fatalf("review missing %s in %+v", rule, obs)
		}
	}
	if seenRules[ReviewRulePathParameterUndeclared] != 0 || seenRules[ReviewRulePathParameterOptional] != 0 {
		t.Fatalf("Postman path parameter should be auto-declared required: %+v", obs)
	}
	for _, o := range obs {
		if o.Rule == ReviewRuleAuthNotRequired && o.Operation == "POST /submit" && o.Priority != ReviewPriorityHigh {
			t.Fatalf("anonymous write priority = %s, want high", o.Priority)
		}
	}

	byKey := make(map[string]map[string]PlannedTest)
	for _, test := range PlanInventory(inv) {
		if byKey[test.Operation] == nil {
			byKey[test.Operation] = make(map[string]PlannedTest)
		}
		byKey[test.Operation][test.RiskArea] = test
	}
	if _, ok := byKey["POST /submit"]["xml_external_entity"]; !ok {
		t.Fatalf("POST /submit plan missing xml_external_entity: %+v", byKey["POST /submit"])
	}
	if _, ok := byKey["POST /submit"]["injection"]; !ok {
		t.Fatalf("POST /submit plan missing injection: %+v", byKey["POST /submit"])
	}
	if _, ok := byKey["GET /items/{id}"]["authorization"]; !ok {
		t.Fatalf("GET /items/{id} plan missing authorization: %+v", byKey["GET /items/{id}"])
	}
	if _, ok := byKey["POST /upload"]["file_handling"]; !ok {
		t.Fatalf("POST /upload plan missing file_handling: %+v", byKey["POST /upload"])
	}
}

func findPostmanOperation(t *testing.T, spec *Spec, key string) Operation {
	t.Helper()
	for _, op := range spec.Operations {
		if op.Key() == key {
			return op
		}
	}
	t.Fatalf("operation %q not found in %+v", key, spec.Operations)
	return Operation{}
}
