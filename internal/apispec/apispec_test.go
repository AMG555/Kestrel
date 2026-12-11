package apispec

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseOpenAPI3Servers(t *testing.T) {
	spec, err := Parse([]byte(`
openapi: 3.0.3
info:
  title: Payments API
  version: 1.2.0
servers:
  - url: https://api.example.com/v1
  - url: https://api.example.com/v1
  - url: https://staging.example.com/v1
`))
	if err != nil {
		t.Fatal(err)
	}
	if spec.Title != "Payments API" || spec.Version != "1.2.0" {
		t.Fatalf("info not read: %+v", spec)
	}
	want := []string{"https://api.example.com/v1", "https://staging.example.com/v1"}
	if len(spec.BaseURLs) != len(want) {
		t.Fatalf("base URLs = %v, want %v", spec.BaseURLs, want)
	}
	for i := range want {
		if spec.BaseURLs[i] != want[i] {
			t.Fatalf("base URL[%d] = %q, want %q (declaration order, deduplicated)", i, spec.BaseURLs[i], want[i])
		}
	}
	if len(spec.Unresolved) != 0 {
		t.Fatalf("unexpected unresolved: %v", spec.Unresolved)
	}
}

func TestParseOpenAPI3ServerVariablesUseDefaults(t *testing.T) {
	spec, err := Parse([]byte(`
openapi: 3.1.0
servers:
  - url: "{scheme}://{host}/api"
    variables:
      scheme:
        default: https
      host:
        default: api.example.com
`))
	if err != nil {
		t.Fatal(err)
	}
	if len(spec.BaseURLs) != 1 || spec.BaseURLs[0] != "https://api.example.com/api" {
		t.Fatalf("server variable defaults not substituted: %+v", spec)
	}
}

func TestParseOpenAPI3UnresolvedServerIsReported(t *testing.T) {
	// A relative server path and a variable with no default cannot be turned
	// into an absolute base URL; they must be surfaced, never silently dropped.
	spec, err := Parse([]byte(`
openapi: 3.0.0
servers:
  - url: /api
  - url: "{scheme}://api.example.com"
`))
	if err != nil {
		t.Fatal(err)
	}
	if len(spec.BaseURLs) != 0 {
		t.Fatalf("nothing is absolute, got %v", spec.BaseURLs)
	}
	if len(spec.Unresolved) != 2 {
		t.Fatalf("unresolved = %v, want both declared URLs", spec.Unresolved)
	}
}

func TestParseSwagger2HostBasePathSchemes(t *testing.T) {
	spec, err := Parse([]byte(`
swagger: "2.0"
info:
  title: Legacy API
  version: "1.0"
host: legacy.example.com
basePath: /v2
schemes:
  - https
  - http
`))
	if err != nil {
		t.Fatal(err)
	}
	if len(spec.BaseURLs) != 2 {
		t.Fatalf("base URLs = %v, want one per scheme", spec.BaseURLs)
	}
	if spec.BaseURLs[0] != "https://legacy.example.com/v2" || spec.BaseURLs[1] != "http://legacy.example.com/v2" {
		t.Fatalf("unexpected base URLs: %v", spec.BaseURLs)
	}
}

func TestParseSwagger2DefaultsToHTTPS(t *testing.T) {
	spec, err := Parse([]byte("swagger: \"2.0\"\nhost: legacy.example.com\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(spec.BaseURLs) != 1 || spec.BaseURLs[0] != "https://legacy.example.com" {
		t.Fatalf("a swagger doc with no schemes should default to https: %v", spec.BaseURLs)
	}
}

func TestParseSwagger2WithoutHostIsUnresolved(t *testing.T) {
	spec, err := Parse([]byte("swagger: \"2.0\"\nbasePath: /v2\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(spec.BaseURLs) != 0 || len(spec.Unresolved) == 0 {
		t.Fatalf("a host-less swagger doc declares no absolute surface: %+v", spec)
	}
}

func TestParseAcceptsJSON(t *testing.T) {
	spec, err := Parse([]byte(`{"openapi":"3.0.0","servers":[{"url":"https://json.example.com"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(spec.BaseURLs) != 1 || spec.BaseURLs[0] != "https://json.example.com" {
		t.Fatalf("JSON document not parsed: %+v", spec)
	}
}

func TestParseRefusesNonAPISpec(t *testing.T) {
	for _, doc := range []string{
		"just: some\narbitrary: yaml\n",
		`{"hello":"world"}`,
		"openapi: 2.0.0\n",
	} {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Fatalf("Parse accepted a non-OpenAPI/Swagger document: %q", doc)
		}
	}
}

func TestLoadReadsFromDisk(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "openapi.yaml")
	if err := os.WriteFile(path, []byte("openapi: 3.0.0\nservers:\n  - url: https://load.example.com\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	spec, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(spec.BaseURLs) != 1 || spec.BaseURLs[0] != "https://load.example.com" {
		t.Fatalf("unexpected spec: %+v", spec)
	}

	if _, err := Load(filepath.Join(dir, "missing.yaml")); err == nil {
		t.Fatal("loading a missing file should fail")
	}
}

func TestParseErrorNamesTheDocument(t *testing.T) {
	_, err := Parse([]byte("openapi: 3.0.0\nservers: [ this is not a list of maps\n"))
	if err == nil || !strings.Contains(err.Error(), "parse API specification") {
		t.Fatalf("malformed document should fail with a parse error, got %v", err)
	}
}
