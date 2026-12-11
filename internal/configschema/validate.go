package configschema

import (
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Violation is one value-level problem found in a config document.
type Violation struct {
	// Path is the dot-separated config key, with array indices in brackets.
	Path string `json:"path"`
	// Line is the 1-based line of the offending value in the source document,
	// or 0 when unknown.
	Line int `json:"line,omitempty"`
	// Message is a short, human-readable description of the problem.
	Message string `json:"message"`
}

// String renders the violation as "path: message (line N)".
func (v Violation) String() string {
	path := v.Path
	if path == "" {
		path = "(root)"
	}
	if v.Line > 0 {
		return fmt.Sprintf("%s: %s (line %d)", path, v.Message, v.Line)
	}
	return fmt.Sprintf("%s: %s", path, v.Message)
}

// Validate parses a YAML config document and reports each value that violates
// the schema: a wrong type, a value outside a closed vocabulary, or a number
// outside its allowed range.
//
// Keys that map to no field are deliberately not reported here — the dedicated
// config.UnknownKeys walk owns those — so the two checks never double-report.
// Neither is the caller forced to fail: this is an advisory check, and a config
// that violates the schema still loads (the roadmap's "fewer misconfigs", not
// "refuse to start").
func Validate(data []byte) ([]Violation, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	if len(doc.Content) == 0 {
		return nil, nil
	}
	root, err := Schema()
	if err != nil {
		return nil, err
	}
	var out []Violation
	walkValue(doc.Content[0], root.ValueSchema, "", &out)
	return out, nil
}

// ValidateFile is Validate over a file path.
func ValidateFile(path string) ([]Violation, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Validate(data)
}

// walkValue checks one YAML node against the schema for the value at path.
func walkValue(node *yaml.Node, s *ValueSchema, path string, out *[]Violation) {
	if node == nil || s == nil {
		return
	}
	switch node.Kind {
	case yaml.AliasNode:
		walkValue(node.Alias, s, path, out)
		return
	case yaml.DocumentNode:
		for _, child := range node.Content {
			walkValue(child, s, path, out)
		}
		return
	}
	if isNullScalar(node) {
		return
	}

	switch s.Type {
	case "object":
		walkObject(node, s, path, out)
	case "array":
		walkArray(node, s, path, out)
	case "integer":
		checkNumber(node, s, path, out, true)
	case "number":
		checkNumber(node, s, path, out, false)
	case "boolean":
		if node.Kind != yaml.ScalarNode || node.Tag != "!!bool" {
			addViolation(out, path, node, "expected a boolean (true or false)")
		}
	case "string":
		if node.Kind != yaml.ScalarNode {
			addViolation(out, path, node, "expected a string")
			return
		}
		checkString(node, s, path, out)
	default:
		// An unconstrained schema: nothing to check.
	}
}

func walkObject(node *yaml.Node, s *ValueSchema, path string, out *[]Violation) {
	if node.Kind != yaml.MappingNode {
		addViolation(out, path, node, "expected a mapping")
		return
	}
	mapValues, _ := s.AdditionalProperties.(*ValueSchema)
	for i := 0; i+1 < len(node.Content); i += 2 {
		key := node.Content[i]
		value := node.Content[i+1]
		child, known := s.Properties[key.Value]
		if !known {
			// An unknown struct key is UnknownKeys' job; a dynamic map's value
			// is still checked against the map's value schema.
			if mapValues != nil {
				walkValue(value, mapValues, joinPath(path, key.Value), out)
			}
			continue
		}
		walkValue(value, child, joinPath(path, key.Value), out)
	}
}

func walkArray(node *yaml.Node, s *ValueSchema, path string, out *[]Violation) {
	if node.Kind != yaml.SequenceNode {
		addViolation(out, path, node, "expected a list")
		return
	}
	if s.Items == nil {
		return
	}
	for i, item := range node.Content {
		walkValue(item, s.Items, fmt.Sprintf("%s[%d]", path, i), out)
	}
}

// checkNumber validates a scalar against an integer or number schema, including
// its inclusive range. A value that cannot be read as a number at all is a
// type error.
func checkNumber(node *yaml.Node, s *ValueSchema, path string, out *[]Violation, integral bool) {
	want := "a number"
	if integral {
		want = "an integer"
	}
	if node.Kind != yaml.ScalarNode {
		addViolation(out, path, node, "expected "+want)
		return
	}
	value, err := strconv.ParseFloat(strings.ReplaceAll(node.Value, "_", ""), 64)
	if err != nil || (integral && value != float64(int64(value))) {
		addViolation(out, path, node, fmt.Sprintf("expected %s, got %q", want, node.Value))
		return
	}
	if s.Minimum != nil && value < *s.Minimum {
		addViolation(out, path, node, fmt.Sprintf("value %s is below the minimum %s", node.Value, formatBound(*s.Minimum)))
	}
	if s.Maximum != nil && value > *s.Maximum {
		addViolation(out, path, node, fmt.Sprintf("value %s is above the maximum %s", node.Value, formatBound(*s.Maximum)))
	}
}

// checkString applies a string schema's closed vocabulary and pattern.
func checkString(node *yaml.Node, s *ValueSchema, path string, out *[]Violation) {
	value := strings.TrimSpace(node.Value)
	// An empty string means "unset": every closed-vocabulary field in Kestrel
	// defaults an empty value (an effective-getter or a normalizer), so an
	// explicit "" is not a mistake.
	if len(s.Enum) > 0 && value != "" && !enumContains(s.Enum, value) {
		addViolation(out, path, node, fmt.Sprintf("value %q is not one of: %s", value, strings.Join(s.Enum, ", ")))
	}
	if s.Pattern != "" {
		re, err := regexp.Compile(s.Pattern)
		if err == nil && !re.MatchString(node.Value) {
			addViolation(out, path, node, fmt.Sprintf("value %q does not match %s", node.Value, s.Pattern))
		}
	}
}

// enumContains matches case-insensitively, mirroring the runtime normalizers
// (NormalizeAgentMode, EgressNoiseProfileEffective) that lower-case a value
// before use, so a capitalized spelling is not reported as an error.
func enumContains(values []string, want string) bool {
	for _, v := range values {
		if strings.EqualFold(strings.TrimSpace(v), want) {
			return true
		}
	}
	return false
}

func addViolation(out *[]Violation, path string, node *yaml.Node, message string) {
	line := 0
	if node != nil {
		line = node.Line
	}
	*out = append(*out, Violation{Path: path, Line: line, Message: message})
}

func isNullScalar(node *yaml.Node) bool {
	return node.Kind == yaml.ScalarNode && node.Tag == "!!null"
}

func joinPath(prefix, key string) string {
	if prefix == "" {
		return key
	}
	return prefix + "." + key
}

func formatBound(v float64) string {
	return strconv.FormatFloat(v, 'g', -1, 64)
}
