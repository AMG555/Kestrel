package configschema

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

// TestValidateExampleConfigIsClean is the acceptance test: the shipped example
// is the reference config, so any constraint that rejects it is a false
// positive in the schema or the walker.
func TestValidateExampleConfigIsClean(t *testing.T) {
	t.Parallel()
	path := filepath.Join("..", "..", "config.example.yaml")
	violations, err := ValidateFile(path)
	if err != nil {
		t.Fatalf("ValidateFile(%s): %v", path, err)
	}
	if len(violations) != 0 {
		t.Fatalf("config.example.yaml should be schema-clean, got: %v", violations)
	}
}

func TestValidateCatchesValueMistakes(t *testing.T) {
	t.Parallel()
	doc := []byte(`
log:
  level: verbose
security:
  egress_noise_profile: turbo
agent:
  max_iterations: 0
  shell_timeout_seconds: -5
pricing:
  max_run_usd: -1
  warn_fraction: 1.5
`)
	got := mustValidate(t, doc)
	want := map[string]bool{
		"log.level":                     true,
		"security.egress_noise_profile": true,
		"agent.max_iterations":          true,
		"agent.shell_timeout_seconds":   true,
		"pricing.max_run_usd":           true,
		"pricing.warn_fraction":         true,
	}
	if len(got) != len(want) {
		t.Fatalf("violations = %v, want %d", got, len(want))
	}
	for _, v := range got {
		if !want[v.Path] {
			t.Fatalf("unexpected violation %q (all: %v)", v.Path, got)
		}
		if v.Line == 0 {
			t.Fatalf("violation %q has no source line", v.Path)
		}
	}
}

func TestValidateCatchesTypeAndNesting(t *testing.T) {
	t.Parallel()
	doc := []byte(`
server:
  port: not-a-number
ai:
  channels:
    primary:
      api_key: [not, a, string]
agents_dir: [one, two]
`)
	got := mustValidate(t, doc)
	paths := map[string]string{}
	for _, v := range got {
		paths[v.Path] = v.Message
	}
	// A nested dynamic-map value is validated.
	if _, ok := paths["ai.channels.primary.api_key"]; !ok {
		t.Fatalf("map value not validated: %v", got)
	}
	// A list where a string is expected is a type error.
	if _, ok := paths["agents_dir"]; !ok {
		t.Fatalf("list/string mismatch not reported: %v", got)
	}
	// A string that is not a number is an error.
	if _, ok := paths["server.port"]; !ok {
		t.Fatalf("non-numeric port not reported: %v", got)
	}
}

func TestValidateIgnoresUnknownKeys(t *testing.T) {
	t.Parallel()
	// Unknown keys belong to config.UnknownKeys; the schema walk must not
	// duplicate them, or a single typo would be reported twice.
	got := mustValidate(t, []byte("security:\n  egress_noise_profiles: quiet\nnot_a_key: 1\n"))
	if len(got) != 0 {
		t.Fatalf("unknown keys should not produce schema violations, got: %v", got)
	}
}

func TestValidateAcceptsNullAndAliases(t *testing.T) {
	t.Parallel()
	got := mustValidate(t, []byte("log:\nlevel: ~\n"))
	if len(got) != 0 {
		t.Fatalf("an explicit null should be accepted, got: %v", got)
	}
}

func TestValidateEnumIsCaseInsensitive(t *testing.T) {
	t.Parallel()
	// The runtime lower-cases these before use, so a capitalized spelling is
	// not a mistake.
	got := mustValidate(t, []byte("log:\n  level: INFO\n"))
	if len(got) != 0 {
		t.Fatalf("capitalized enum should be accepted, got: %v", got)
	}
}

func TestValidateEmptyEnumIsUnset(t *testing.T) {
	t.Parallel()
	// Every closed-vocabulary field defaults an empty value, so an explicit ""
	// is unset, not a mistake.
	got := mustValidate(t, []byte("log:\n  level: \"\"\nscan:\n  mode: \"\"\n"))
	if len(got) != 0 {
		t.Fatalf("empty enum value should be accepted, got: %v", got)
	}
}

func TestValidateScanModeEnum(t *testing.T) {
	t.Parallel()
	if got := mustValidate(t, []byte("scan:\n  mode: deep\n")); len(got) != 0 {
		t.Fatalf("a valid scan mode should pass, got: %v", got)
	}
	got := mustValidate(t, []byte("scan:\n  mode: turbo\n"))
	if len(got) != 1 || got[0].Path != "scan.mode" {
		t.Fatalf("an unknown scan mode must be reported: %v", got)
	}
}

func TestSchemaJSONIsWellFormed(t *testing.T) {
	t.Parallel()
	data, err := SchemaJSON(true)
	if err != nil {
		t.Fatalf("SchemaJSON: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("schema is not valid JSON: %v", err)
	}
	if doc["$schema"] != Draft2020 {
		t.Fatalf("$schema = %v, want %s", doc["$schema"], Draft2020)
	}
	if doc["type"] != "object" {
		t.Fatalf("root type = %v, want object", doc["type"])
	}
	props, ok := doc["properties"].(map[string]any)
	if !ok {
		t.Fatalf("root has no properties object")
	}
	for _, key := range []string{"server", "security", "agent", "multi_agent"} {
		if _, ok := props[key]; !ok {
			t.Fatalf("schema is missing top-level property %q", key)
		}
	}
	if doc["additionalProperties"] != false {
		t.Fatalf("root additionalProperties = %v, want false", doc["additionalProperties"])
	}
}

func TestSchemaCarriesCuratedConstraints(t *testing.T) {
	t.Parallel()
	root, err := Schema()
	if err != nil {
		t.Fatalf("Schema: %v", err)
	}
	level := lookup(root.ValueSchema, "log.level")
	if level == nil || len(level.Enum) != 4 || level.Enum[0] != "debug" {
		t.Fatalf("log.level schema = %+v, want the four canonical levels", level)
	}
	maxIter := lookup(root.ValueSchema, "agent.max_iterations")
	if maxIter == nil || maxIter.Minimum == nil || *maxIter.Minimum != 1 {
		t.Fatalf("agent.max_iterations schema = %+v, want minimum 1", maxIter)
	}
	maxCalls := lookup(root.ValueSchema, "agent.max_tool_calls")
	if maxCalls == nil || maxCalls.Minimum == nil || *maxCalls.Minimum != 0 {
		t.Fatalf("agent.max_tool_calls schema = %+v, want minimum 0", maxCalls)
	}
	reserve := lookup(root.ValueSchema, "pricing.reserve_fraction")
	if reserve == nil || reserve.Minimum == nil || reserve.Maximum == nil || *reserve.Maximum != 1 {
		t.Fatalf("pricing.reserve_fraction schema = %+v, want range [0,1]", reserve)
	}
}

func TestSchemaJSONIsStable(t *testing.T) {
	t.Parallel()
	first, err := SchemaJSON(false)
	if err != nil {
		t.Fatal(err)
	}
	second, err := SchemaJSON(false)
	if err != nil {
		t.Fatal(err)
	}
	if string(first) != string(second) {
		t.Fatal("schema JSON is not byte-stable across calls")
	}
	if !strings.Contains(string(first), `"enum":["debug","info","warn","error"]`) {
		t.Fatalf("schema JSON missing the log.level enum: %s", first)
	}
}

func mustValidate(t *testing.T, doc []byte) []Violation {
	t.Helper()
	got, err := Validate(doc)
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	return got
}

func TestValidateWebSearchAndDedupeConstraints(t *testing.T) {
	t.Parallel()
	got := mustValidate(t, []byte("web_search:\n  provider: google\n  timeout_seconds: -1\ndedupe:\n  evidence_containment: 1.5\n  evidence_jaccard: -0.2\n"))
	want := map[string]bool{
		"web_search.provider":         true,
		"web_search.timeout_seconds":  true,
		"dedupe.evidence_containment": true,
		"dedupe.evidence_jaccard":     true,
	}
	if len(got) != len(want) {
		t.Fatalf("violations = %v", got)
	}
	for _, v := range got {
		if !want[v.Path] {
			t.Fatalf("unexpected violation %q", v.Path)
		}
	}
	if v := mustValidate(t, []byte("web_search:\n  provider: tavily\n  timeout_seconds: 5\ndedupe:\n  evidence_containment: 0.8\n  evidence_jaccard: 0.5\n")); len(v) != 0 {
		t.Fatalf("valid values produced violations: %v", v)
	}
}

func TestValidateCatchesContainerSandboxMistakes(t *testing.T) {
	t.Parallel()
	doc := []byte(`
security:
  sandbox:
    mode: required
    backend: vm
    container:
      runtime: lxc
      memory_mb: 9999999
      cpus: 300
      pids_limit: 999999
`)
	got := mustValidate(t, doc)
	want := map[string]bool{
		"security.sandbox.backend":              true,
		"security.sandbox.container.runtime":    true,
		"security.sandbox.container.memory_mb":  true,
		"security.sandbox.container.cpus":       true,
		"security.sandbox.container.pids_limit": true,
	}
	if len(got) != len(want) {
		t.Fatalf("violations = %v, want %d", got, len(want))
	}
	for _, v := range got {
		if !want[v.Path] {
			t.Fatalf("unexpected violation %q (all: %v)", v.Path, got)
		}
	}
}

func TestValidateCatchesMITMMistakes(t *testing.T) {
	t.Parallel()
	doc := []byte(`
mitm:
  max_body_bytes: -1
  connect_timeout_seconds: 999
  idle_timeout_seconds: 9999
  ca_valid_days: 99999
  ca_rotate_before_days: 999
  max_connections: 999999
`)
	got := mustValidate(t, doc)
	want := map[string]bool{
		"mitm.max_body_bytes":          true,
		"mitm.connect_timeout_seconds": true,
		"mitm.idle_timeout_seconds":    true,
		"mitm.ca_valid_days":           true,
		"mitm.ca_rotate_before_days":   true,
		"mitm.max_connections":         true,
	}
	if len(got) != len(want) {
		t.Fatalf("violations = %v, want %d", got, len(want))
	}
	for _, v := range got {
		if !want[v.Path] {
			t.Fatalf("unexpected violation %q (all: %v)", v.Path, got)
		}
	}
	if v := mustValidate(t, []byte("mitm:\n  max_body_bytes: 65536\n  max_connections: 128\n")); len(v) != 0 {
		t.Fatalf("valid mitm values produced violations: %v", v)
	}
}

func TestValidateInterceptionConstraints(t *testing.T) {
	t.Parallel()
	doc := []byte(`
interception:
  enabled: false
  turbo:
    max_ttl_seconds: 90000
    default_ttl_seconds: -1
  rules:
    - name: bad
      action: audit
      tool: execute
`)
	got := mustValidate(t, doc)
	want := map[string]bool{
		"interception.turbo.max_ttl_seconds":     true,
		"interception.turbo.default_ttl_seconds": true,
		"interception.rules[0].action":           true,
	}
	if len(got) != len(want) {
		t.Fatalf("violations = %v, want paths %v", got, want)
	}
	for _, v := range got {
		if !want[v.Path] {
			t.Fatalf("unexpected violation %q (all: %v)", v.Path, got)
		}
	}
	clean := []byte(`
interception:
  enabled: true
  turbo:
    max_ttl_seconds: 120
    default_ttl_seconds: 60
  rules:
    - action: Allow
      tool: browser_*
    - action: DENY
      tool: execute
`)
	if v := mustValidate(t, clean); len(v) != 0 {
		t.Fatalf("valid interception config flagged: %v", v)
	}
}

func TestValidateCompanySyncBounds(t *testing.T) {
	t.Parallel()
	got := mustValidate(t, []byte(`
companies:
  inventory_sync_enabled: true
  max_sync_bytes: 9000000
  max_sync_assets: 99999
  max_sync_projects: 9999
  sync_connectors:
    timeout_seconds: 61
    max_response_bytes: 9000000
`))
	want := map[string]bool{
		"companies.max_sync_bytes":                     true,
		"companies.max_sync_assets":                    true,
		"companies.max_sync_projects":                  true,
		"companies.sync_connectors.timeout_seconds":    true,
		"companies.sync_connectors.max_response_bytes": true,
	}
	if len(got) != len(want) {
		t.Fatalf("violations = %v, want %d", got, len(want))
	}
	for _, v := range got {
		if !want[v.Path] {
			t.Fatalf("unexpected violation %q (all: %v)", v.Path, got)
		}
	}
}
