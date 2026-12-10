package config

import (
	"os"
	"reflect"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// UnknownKeys reports dot-separated paths of keys in a YAML config document
// that do not correspond to any field of Config.
//
// YAML decoding silently ignores keys it does not recognise, so a typo like
// `egress_noise_profile` spelled `egress_noise_profiles` (or a key placed one
// level too deep) becomes a silent no-op: the operator believes a guard is on
// when it never armed. This function makes those keys visible so a doctor check
// can warn about them. It is advisory only — nothing here changes how a config
// is loaded.
//
// Dynamic maps (`map[string]T`, `map[string]any`) are walked by value type, and
// a type that implements yaml.Unmarshaler is treated as opaque, so no
// false-positive is reported for a key that a custom decoder accepts.
func UnknownKeys(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return UnknownKeysFromBytes(data)
}

// UnknownKeysFromBytes is UnknownKeys over an in-memory document.
func UnknownKeysFromBytes(data []byte) ([]string, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	if len(doc.Content) == 0 {
		return nil, nil
	}
	var out []string
	walkYAMLKeys(doc.Content[0], reflect.TypeOf(Config{}), "", &out)
	sort.Strings(out)
	return out, nil
}

// walkYAMLKeys walks node against the Go type it should decode into and records
// any mapping key that has no matching struct field.
func walkYAMLKeys(node *yaml.Node, t reflect.Type, prefix string, out *[]string) {
	if node == nil || t == nil {
		return
	}
	switch node.Kind {
	case yaml.AliasNode:
		walkYAMLKeys(node.Alias, t, prefix, out)
		return
	case yaml.DocumentNode:
		for _, child := range node.Content {
			walkYAMLKeys(child, t, prefix, out)
		}
		return
	}

	for t.Kind() == reflect.Ptr {
		t = t.Elem()
	}
	if implementsYAMLUnmarshaler(t) {
		return
	}

	switch node.Kind {
	case yaml.MappingNode:
		switch t.Kind() {
		case reflect.Struct:
			fields := yamlStructFields(t)
			for i := 0; i+1 < len(node.Content); i += 2 {
				key := node.Content[i]
				value := node.Content[i+1]
				ft, ok := fields[key.Value]
				path := joinConfigKey(prefix, key.Value)
				if !ok {
					*out = append(*out, path)
					continue
				}
				walkYAMLKeys(value, ft, path, out)
			}
		case reflect.Map:
			// Map keys are operator-chosen names, so only the value type is
			// validated.
			for i := 0; i+1 < len(node.Content); i += 2 {
				key := node.Content[i]
				value := node.Content[i+1]
				walkYAMLKeys(value, t.Elem(), joinConfigKey(prefix, key.Value), out)
			}
		}
	case yaml.SequenceNode:
		elem := t
		if t.Kind() == reflect.Slice || t.Kind() == reflect.Array {
			elem = t.Elem()
		}
		for _, item := range node.Content {
			walkYAMLKeys(item, elem, prefix, out)
		}
	}
}

// yamlStructFields maps each YAML key a struct accepts to its field type,
// flattening anonymous (embedded) structs and honouring inline tags.
func yamlStructFields(t reflect.Type) map[string]reflect.Type {
	out := make(map[string]reflect.Type)
	for i := 0; i < t.NumField(); i++ {
		field := t.Field(i)
		tag := field.Tag.Get("yaml")
		name, opts := splitYAMLTags(tag)
		if name == "-" {
			continue
		}
		if name == "" {
			// Embedded struct without a name: its fields are inlined.
			if field.Anonymous {
				ft := field.Type
				for ft.Kind() == reflect.Ptr {
					ft = ft.Elem()
				}
				if ft.Kind() == reflect.Struct {
					for k, v := range yamlStructFields(ft) {
						out[k] = v
					}
				}
			}
			continue
		}
		out[name] = field.Type
		_ = opts
	}
	return out
}

func splitYAMLTags(tag string) (name string, opts string) {
	if tag == "" {
		return "", ""
	}
	parts := strings.SplitN(tag, ",", 2)
	name = strings.TrimSpace(parts[0])
	if len(parts) == 2 {
		opts = parts[1]
	}
	return name, opts
}

func implementsYAMLUnmarshaler(t reflect.Type) bool {
	if t == nil {
		return false
	}
	unmarshaler := reflect.TypeOf((*yaml.Unmarshaler)(nil)).Elem()
	if t.Implements(unmarshaler) {
		return true
	}
	if reflect.PointerTo(t).Implements(unmarshaler) {
		return true
	}
	return t.Kind() == reflect.Interface
}

func joinConfigKey(prefix, key string) string {
	if prefix == "" {
		return key
	}
	return prefix + "." + key
}
