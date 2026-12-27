// Package configschema builds a single JSON Schema (draft 2020-12) description
// of Kestrel's configuration and validates a YAML config document against it.
//
// YAML decoding silently accepts a value it should refuse: a closed-vocabulary
// field set to a misspelling, or a number outside its allowed range, loads
// without error and only misbehaves at runtime. The unknown-key walk in
// package config catches keys that map to no field; this package is its
// value-level counterpart.
//
// One description has two consumers. SchemaJSON renders it as a JSON Schema
// document for editor tooling and a human. Validate walks a config document
// against the same description and reports each value whose type, closed
// vocabulary or numeric range is wrong. Because both read one description they
// cannot drift apart.
package configschema

import (
	"encoding"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"time"

	"kestrel/internal/config"

	"gopkg.in/yaml.v3"
)

// Draft2020 is the JSON Schema dialect every emitted document declares.
const Draft2020 = "https://json-schema.org/draft/2020-12/schema"

// Schema is a JSON Schema description of one configuration value. Only the
// keywords this generator emits are modeled; the zero value is an
// unconstrained ("anything") schema, which marshals to an empty object.
type ValueSchema struct {
	Type string `json:"type,omitempty"`
	// Properties maps a JSON property name to its value schema (objects only).
	Properties map[string]*ValueSchema `json:"properties,omitempty"`
	// AdditionalProperties is false for a struct (no key beyond Properties is
	// allowed) or a *ValueSchema describing the value of every entry in a dynamic
	// map. It is nil when unconstrained.
	AdditionalProperties any          `json:"additionalProperties,omitempty"`
	Items                *ValueSchema `json:"items,omitempty"`
	// Enum is the closed vocabulary a scalar string value must belong to.
	Enum []string `json:"enum,omitempty"`
	// Minimum and Maximum bound a numeric value inclusively.
	Minimum *float64 `json:"minimum,omitempty"`
	Maximum *float64 `json:"maximum,omitempty"`
	Pattern string   `json:"pattern,omitempty"`
}

// Document is the top-level schema for a Kestrel config file.
type Document struct {
	Version string `json:"$schema"`
	Title   string `json:"title"`
	*ValueSchema
}

var (
	buildOnce sync.Once
	builtDoc  *Document
	builtErr  error
)

// Schema returns the single JSON Schema description of Kestrel's configuration,
// built once from the config.Config type and cached.
func Schema() (*Document, error) {
	buildOnce.Do(func() {
		root, err := generate()
		if err != nil {
			builtErr = err
			return
		}
		builtDoc = &Document{
			Version:     Draft2020,
			Title:       "Kestrel configuration",
			ValueSchema: root,
		}
	})
	return builtDoc, builtErr
}

// SchemaJSON renders the schema as JSON. Indented output is stable: the config
// type is walked deterministically and encoding/json sorts map keys.
func SchemaJSON(indent bool) ([]byte, error) {
	doc, err := Schema()
	if err != nil {
		return nil, err
	}
	if indent {
		return json.MarshalIndent(doc, "", "  ")
	}
	return json.Marshal(doc)
}

// generate reflects config.Config into a schema and applies Kestrel's curated
// value constraints (closed vocabularies and numeric ranges).
func generate() (*ValueSchema, error) {
	root := schemaFor(reflect.TypeOf(config.Config{}))
	if root == nil || root.Type != "object" {
		return nil, fmt.Errorf("configschema: config.Config did not reflect to an object schema")
	}
	applyConstraints(root)
	return root, nil
}

var (
	timeType          = reflect.TypeOf(time.Time{})
	yamlUnmarshalerTy = reflect.TypeOf((*yaml.Unmarshaler)(nil)).Elem()
	textUnmarshalerTy = reflect.TypeOf((*encoding.TextUnmarshaler)(nil)).Elem()
)

// schemaFor returns the schema for a Go type as YAML decodes it. Types that
// decode through a custom unmarshaler are treated as opaque: their internal
// shape is not the shape of the YAML they accept, so no constraint is offered.
func schemaFor(t reflect.Type) *ValueSchema {
	for t != nil && t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t == nil {
		return &ValueSchema{}
	}
	if t == timeType {
		return &ValueSchema{Type: "string"}
	}
	if isOpaque(t) {
		return &ValueSchema{}
	}

	switch t.Kind() {
	case reflect.Bool:
		return &ValueSchema{Type: "boolean"}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return &ValueSchema{Type: "integer"}
	case reflect.Float32, reflect.Float64:
		return &ValueSchema{Type: "number"}
	case reflect.String:
		return &ValueSchema{Type: "string"}
	case reflect.Slice, reflect.Array:
		if t.Elem().Kind() == reflect.Uint8 {
			// []byte marshals to a JSON string.
			return &ValueSchema{Type: "string"}
		}
		return &ValueSchema{Type: "array", Items: schemaFor(t.Elem())}
	case reflect.Map:
		if t.Key().Kind() != reflect.String {
			return &ValueSchema{}
		}
		return &ValueSchema{Type: "object", AdditionalProperties: schemaFor(t.Elem())}
	case reflect.Struct:
		props := make(map[string]*ValueSchema)
		for name, ft := range yamlFields(t) {
			props[name] = schemaFor(ft)
		}
		s := &ValueSchema{Type: "object", Properties: props}
		if len(props) > 0 {
			s.AdditionalProperties = false
		}
		return s
	default:
		return &ValueSchema{}
	}
}

// isOpaque reports whether a type decodes through a custom unmarshaler (or is an
// untyped interface), so the reflector should not constrain its value.
func isOpaque(t reflect.Type) bool {
	if t.Kind() == reflect.Interface {
		return true
	}
	if t.Implements(yamlUnmarshalerTy) || reflect.PointerTo(t).Implements(yamlUnmarshalerTy) {
		return true
	}
	if t.Implements(textUnmarshalerTy) || reflect.PointerTo(t).Implements(textUnmarshalerTy) {
		return true
	}
	return false
}

// yamlFields maps each YAML key a struct accepts to its field type, flattening
// anonymous (embedded) structs and skipping fields tagged `yaml:"-"`. It mirrors
// the walk config.UnknownKeys uses, so the two checks agree on which keys exist.
func yamlFields(t reflect.Type) map[string]reflect.Type {
	out := make(map[string]reflect.Type)
	for i := 0; i < t.NumField(); i++ {
		field := t.Field(i)
		name := strings.SplitN(field.Tag.Get("yaml"), ",", 2)[0]
		name = strings.TrimSpace(name)
		switch {
		case name == "-":
			continue
		case name == "":
			if field.Anonymous {
				ft := field.Type
				for ft.Kind() == reflect.Pointer {
					ft = ft.Elem()
				}
				if ft.Kind() == reflect.Struct {
					for k, v := range yamlFields(ft) {
						out[k] = v
					}
				}
			}
		default:
			out[name] = field.Type
		}
	}
	return out
}

// applyConstraints attaches Kestrel's curated value constraints to the fields
// whose consumer enforces a closed vocabulary or a numeric range. Every value
// here is taken from the code that reads the field, so a warning names a value
// the runtime would actually refuse (or silently misread).
func applyConstraints(root *ValueSchema) {
	setEnum(root, "log.level", "debug", "info", "warn", "error")
	setEnum(root, "security.egress_noise_profile", "off", "quiet", "balanced", "aggressive")
	setEnum(root, "multi_agent.orchestration",
		"eino_single", "deep", "plan_execute", "plan-execute", "planexecute", "pe", "supervisor", "super", "sv")
	setEnum(root, "multi_agent.robot_default_agent_mode",
		"eino_single", "deep", "plan_execute", "plan-execute", "planexecute", "pe", "supervisor", "super", "sv")
	setEnum(root, "scan.mode", "quick", "standard", "deep", "diff")
	setEnum(root, "pricing.on_exceeded", "stop", "pause")
	setEnum(root, "web_search.provider", "brave", "tavily")
	setEnum(root, "security.sandbox.backend", "process", "container")
	setEnum(root, "security.sandbox.container.runtime", "auto", "docker", "podman")
	setEnum(root, "interception.rules[].action", "allow", "deny")

	setMin(root, "agent.max_iterations", 1)
	setMin(root, "agent.max_tool_calls", 0)
	setMin(root, "agent.shell_timeout_seconds", -1)
	setMin(root, "pricing.max_run_usd", 0)
	setMin(root, "pricing.pause_timeout_seconds", -1)
	setRange(root, "pricing.warn_fraction", 0, 1)
	setRange(root, "pricing.reserve_fraction", 0, 1)
	setMin(root, "web_search.timeout_seconds", 0)
	setRange(root, "sast.max_findings", 0, 500)
	setRange(root, "autofix.command_timeout_seconds", 0, 300)
	setRange(root, "autofix.max_files", 0, 20)
	setRange(root, "autofix.max_patch_bytes", 0, 1048576)
	setRange(root, "exploration.max_nodes", 0, 5000)
	setRange(root, "exploration.max_edges", 0, 10000)
	setRange(root, "exploration.max_open_intents", 0, 500)
	setRange(root, "interception.turbo.default_ttl_seconds", 0, 86400)
	setRange(root, "interception.turbo.max_ttl_seconds", 0, 86400)
	setRange(root, "mitm.max_body_bytes", 0, 1048576)
	setRange(root, "mitm.connect_timeout_seconds", 0, 300)
	setRange(root, "mitm.idle_timeout_seconds", 0, 3600)
	setRange(root, "mitm.ca_valid_days", 0, 3650)
	setRange(root, "mitm.ca_rotate_before_days", 0, 365)
	setRange(root, "mitm.max_connections", 0, 4096)
	setRange(root, "security.sandbox.container.memory_mb", 0, 1048576)
	setRange(root, "security.sandbox.container.cpus", 0, 256)
	setRange(root, "security.sandbox.container.pids_limit", 0, 65535)
	setRange(root, "companies.max_sync_bytes", 0, 4194304)
	setRange(root, "companies.max_sync_assets", 0, 5000)
	setRange(root, "companies.max_sync_projects", 0, 500)
	setRange(root, "companies.sync_connectors.timeout_seconds", 0, 60)
	setRange(root, "companies.sync_connectors.max_response_bytes", 0, 4194304)
	setRange(root, "verification.timeout_seconds", 0, 30)
	setRange(root, "dedupe.evidence_containment", 0, 1)
	setRange(root, "dedupe.evidence_jaccard", 0, 1)
}

// lookup returns the schema at a dot-separated property path, or nil.
func lookup(root *ValueSchema, path string) *ValueSchema {
	cur := root
	for _, part := range strings.Split(path, ".") {
		if cur == nil {
			return nil
		}
		if strings.HasSuffix(part, "[]") {
			if cur.Properties == nil {
				return nil
			}
			cur = cur.Properties[strings.TrimSuffix(part, "[]")]
			if cur == nil || cur.Items == nil {
				return nil
			}
			cur = cur.Items
			continue
		}
		if cur.Properties == nil {
			return nil
		}
		cur = cur.Properties[part]
	}
	return cur
}

func setEnum(root *ValueSchema, path string, values ...string) {
	if s := lookup(root, path); s != nil {
		s.Enum = values
	}
}

func setMin(root *ValueSchema, path string, lo float64) {
	if s := lookup(root, path); s != nil {
		s.Minimum = &lo
	}
}

func setRange(root *ValueSchema, path string, lo, hi float64) {
	if s := lookup(root, path); s != nil {
		s.Minimum = &lo
		s.Maximum = &hi
	}
}
