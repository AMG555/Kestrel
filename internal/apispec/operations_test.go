package apispec

import (
	"strings"
	"testing"
)

func TestParseWithLimitOpenAPI3Operations(t *testing.T) {
	spec, err := Parse([]byte(`
openapi: 3.0.3
info:
  title: Accounts API
  version: 1.0.0
servers:
  - url: https://api.example.test/v1
security:
  - bearerAuth: []
paths:
  /users/{id}:
    parameters:
      - name: id
        in: path
        required: true
        schema:
          type: string
          format: uuid
      - $ref: '#/components/parameters/Trace'
    get:
      operationId: getUser
      summary: "  Get   user  "
      tags: [Users, Users, " "]
      parameters:
        - name: id
          in: path
          required: false
          schema:
            type: string
    post:
      requestBody:
        $ref: '#/components/requestBodies/UserBody'
    delete:
      deprecated: true
      security: []
  /users:
    get:
      operationId: listUsers
      security:
        - apiKey: []
        - {}
components:
  parameters:
    Trace:
      name: X-Trace
      in: header
  requestBodies:
    UserBody:
      content:
        application/json:
          schema:
            type: object
        application/xml:
          schema:
            type: object
`))
	if err != nil {
		t.Fatal(err)
	}
	if len(spec.Operations) != 4 {
		t.Fatalf("operations = %d (%+v), want 4", len(spec.Operations), spec.Operations)
	}
	wantOrder := []string{"GET /users", "GET /users/{id}", "POST /users/{id}", "DELETE /users/{id}"}
	for i, want := range wantOrder {
		if got := spec.Operations[i].Key(); got != want {
			t.Fatalf("operation[%d] = %q, want %q (deterministic path/method order)", i, got, want)
		}
	}

	list := spec.Operations[0]
	if list.OperationID != "listUsers" {
		t.Fatalf("list operation id = %q", list.OperationID)
	}
	if list.AuthRequired {
		t.Fatalf("security with an empty requirement {} must not be marked auth_required: %+v", list)
	}
	if len(list.SecuritySchemes) != 1 || list.SecuritySchemes[0] != "apiKey" {
		t.Fatalf("list security schemes = %v, want [apiKey]", list.SecuritySchemes)
	}

	get := spec.Operations[1]
	if get.OperationID != "getUser" || get.Summary != "Get user" {
		t.Fatalf("get metadata = %q / %q", get.OperationID, get.Summary)
	}
	if len(get.Tags) != 1 || get.Tags[0] != "Users" {
		t.Fatalf("tags not normalized/deduplicated: %v", get.Tags)
	}
	if !get.AuthRequired || len(get.SecuritySchemes) != 1 || get.SecuritySchemes[0] != "bearerAuth" {
		t.Fatalf("global security not inherited: auth=%v schemes=%v", get.AuthRequired, get.SecuritySchemes)
	}
	if len(get.Parameters) != 2 {
		t.Fatalf("merged parameters = %+v, want 2", get.Parameters)
	}
	idParam := get.Parameters[0]
	if idParam.Name != "id" || idParam.In != "path" || idParam.Required || idParam.Type != "string" || idParam.Format != "" {
		t.Fatalf("operation parameter did not override path parameter: %+v", idParam)
	}
	trace := get.Parameters[1]
	if trace.Name != "X-Trace" || trace.In != "header" {
		t.Fatalf("local parameter $ref not resolved: %+v", trace)
	}

	post := spec.Operations[2]
	if len(post.RequestContentTypes) != 2 || post.RequestContentTypes[0] != "application/json" || post.RequestContentTypes[1] != "application/xml" {
		t.Fatalf("request content types from requestBody $ref = %v", post.RequestContentTypes)
	}

	del := spec.Operations[3]
	if !del.Deprecated {
		t.Fatal("deprecated flag not read")
	}
	if del.AuthRequired || len(del.SecuritySchemes) != 0 {
		t.Fatalf("explicit security: [] must override global security: auth=%v schemes=%v", del.AuthRequired, del.SecuritySchemes)
	}
	if spec.Truncated || spec.UnresolvedRefs != 0 {
		t.Fatalf("unexpected truncation/unresolved: truncated=%v unresolved=%d", spec.Truncated, spec.UnresolvedRefs)
	}
}

func TestParseWithLimitSwagger2Operations(t *testing.T) {
	spec, err := ParseWithLimit([]byte(`
swagger: "2.0"
info:
  title: Legacy
  version: "2"
host: legacy.example.test
basePath: /v2
schemes: [https]
consumes: [application/json]
security:
  - basicAuth: []
paths:
  /pets:
    post:
      operationId: createPet
      parameters:
        - name: body
          in: body
          required: true
          schema:
            type: object
        - name: X-Trace
          in: header
          type: string
    get:
      parameters:
        - name: tag
          in: query
          type: string
        - name: limit
          in: query
          type: integer
          format: int32
  /upload:
    post:
      consumes: [multipart/form-data]
      parameters:
        - name: file
          in: formData
          type: file
`), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(spec.Operations) != 3 {
		t.Fatalf("operations = %+v, want 3", spec.Operations)
	}
	if spec.Operations[0].Key() != "GET /pets" || spec.Operations[1].Key() != "POST /pets" || spec.Operations[2].Key() != "POST /upload" {
		t.Fatalf("unexpected order: %s, %s, %s", spec.Operations[0].Key(), spec.Operations[1].Key(), spec.Operations[2].Key())
	}
	get := spec.Operations[0]
	if len(get.RequestContentTypes) != 0 {
		t.Fatalf("GET without body reported content types: %v", get.RequestContentTypes)
	}
	if !get.AuthRequired || len(get.SecuritySchemes) != 1 || get.SecuritySchemes[0] != "basicAuth" {
		t.Fatalf("global swagger security not inherited: %+v", get)
	}
	if len(get.Parameters) != 2 || get.Parameters[0].Type != "string" || get.Parameters[1].Format != "int32" {
		t.Fatalf("swagger query parameters = %+v", get.Parameters)
	}
	post := spec.Operations[1]
	if len(post.RequestContentTypes) != 1 || post.RequestContentTypes[0] != "application/json" {
		t.Fatalf("document-level consumes not applied to body operation: %v", post.RequestContentTypes)
	}
	upload := spec.Operations[2]
	if len(upload.RequestContentTypes) != 1 || upload.RequestContentTypes[0] != "multipart/form-data" {
		t.Fatalf("operation consumes override = %v", upload.RequestContentTypes)
	}
}

func TestParseWithLimitBoundsOperationsAndMetadata(t *testing.T) {
	var paths strings.Builder
	for _, p := range []string{"/a", "/b", "/c"} {
		paths.WriteString("  " + p + ":\n    get: {}\n")
	}
	doc := "openapi: 3.0.0\npaths:\n" + paths.String()
	spec, err := ParseWithLimit([]byte(doc), 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(spec.Operations) != 2 || !spec.Truncated {
		t.Fatalf("limit 2 produced %d operations truncated=%v", len(spec.Operations), spec.Truncated)
	}
	spec, err = ParseWithLimit([]byte(doc), 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(spec.Operations) != 3 || spec.Truncated {
		t.Fatalf("limit 3 produced %d operations truncated=%v, want exact and not truncated", len(spec.Operations), spec.Truncated)
	}

	// A path over the declared length cap is skipped and reported truncated.
	// YAML/JSON parsers cap key length before this guard, so exercise the
	// operation builder directly with a document that carries one.
	longPath := "/" + strings.Repeat("a", maxPathRunes+1)
	longDoc := &document{
		OpenAPI: "3.0.0",
		Paths: map[string]rawPathItem{
			longPath: {Get: &rawOperation{}},
			"/ok":    {Get: &rawOperation{}},
		},
	}
	ops, _, truncated := parseOperations(longDoc, 10)
	if len(ops) != 1 || ops[0].Path != "/ok" || !truncated {
		t.Fatalf("oversized path handling: ops=%+v truncated=%v", ops, truncated)
	}

	// Excess tags are bounded and mark the inventory truncated.
	var tags []string
	for i := 0; i <= maxTagsPerOperation; i++ {
		tags = append(tags, "tag"+string(rune('a'+i%26))+strings.Repeat("x", i+1))
	}
	doc = "openapi: 3.0.0\npaths:\n  /tags:\n    get:\n      tags:\n"
	for _, tag := range tags {
		doc += "        - " + tag + "\n"
	}
	spec, err = ParseWithLimit([]byte(doc), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(spec.Operations) != 1 || len(spec.Operations[0].Tags) != maxTagsPerOperation || !spec.Truncated {
		t.Fatalf("tag cap: tags=%d truncated=%v", len(spec.Operations[0].Tags), spec.Truncated)
	}
}

func TestParseWithLimitUnresolvedRefsAreCounted(t *testing.T) {
	spec, err := Parse([]byte(`
openapi: 3.0.1
paths:
  /items:
    $ref: '#/components/pathItems/Items'
    get: {}
  /things:
    parameters:
      - $ref: '#/components/parameters/Missing'
    get:
      parameters:
        - $ref: 'https://example.invalid/param.yaml'
      requestBody:
        $ref: '#/components/requestBodies/Missing'
`))
	if err != nil {
		t.Fatal(err)
	}
	// The path-item ref makes /items unresolvable and is skipped; /things still
	// yields one operation while its unresolved refs are counted, not guessed.
	if len(spec.Operations) != 1 || spec.Operations[0].Key() != "GET /things" {
		t.Fatalf("operations = %+v", spec.Operations)
	}
	if spec.UnresolvedRefs != 4 {
		t.Fatalf("unresolved_refs = %d, want 4", spec.UnresolvedRefs)
	}
	if len(spec.Operations[0].Parameters) != 0 || len(spec.Operations[0].RequestContentTypes) != 0 {
		t.Fatalf("unresolved metadata should be omitted: %+v", spec.Operations[0])
	}
}

func TestOperationKeyAndNormalizeSurface(t *testing.T) {
	if got := OperationKey("get", " /pets/{id} "); got != "GET /pets/{id}" {
		t.Fatalf("OperationKey = %q", got)
	}
	op := Operation{Method: "POST", Path: "/orders"}
	if op.Key() != "POST /orders" {
		t.Fatalf("Operation.Key = %q", op.Key())
	}
	cases := map[string]string{
		"  get /pets/{id} ":  "GET /pets/{id}",
		"POST\t/api/orders ": "POST /api/orders",
		"GET /pets/1":        "GET /pets/1",
		"GET /pets/{id} ":    "GET /pets/{id}",
		"surface":            "surface",
		"":                   "",
		"GET":                "GET",
	}
	for in, want := range cases {
		if got := NormalizeSurface(in); got != want {
			t.Fatalf("NormalizeSurface(%q) = %q, want %q", in, got, want)
		}
	}
	if IsHTTPMethod("post") != true || IsHTTPMethod("connect") != false {
		t.Fatal("IsHTTPMethod misclassified a method")
	}
}
