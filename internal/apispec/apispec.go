// Package apispec extracts the surface an API specification declares, so a run
// can be scoped and authorized against what the API says it exposes rather than
// against a hand-typed list. It reads OpenAPI 3.x `servers`, Swagger 2.0
// `host`/`basePath`/`schemes` and Postman Collection v2.1 request URLs and
// returns the absolute base URLs the document declares; a declared URL that
// cannot be resolved to an absolute address
// (a relative server path, or a template variable with no default) is reported
// as unresolved rather than silently dropped, so nobody mistakes a partial
// surface for the whole one.
//
// ParseWithLimit additionally returns the operation inventory the specification
// declares: method, path, operation id, short summary, tags, deprecation flag,
// merged path/operation parameters, declared request content types and the
// effective declared security schemes. Declared metadata is not proof that an
// endpoint exists, is reachable, enforces authentication or was tested.
package apispec

import (
	"fmt"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// MaxOperationsHardCap is the absolute upper bound on operations returned by
// ParseWithLimit.
const MaxOperationsHardCap = 1000

const (
	maxPathRunes           = 2048
	maxOperationIDRunes    = 200
	maxSummaryRunes        = 300
	maxTagRunes            = 64
	maxTagsPerOperation    = 20
	maxParametersPerOp     = 50
	maxParamNameRunes      = 128
	maxParamTypeRunes      = 64
	maxContentTypesPerOp   = 10
	maxContentTypeRunes    = 100
	maxSecuritySchemes     = 20
	maxSecuritySchemeRunes = 100
	maxRefHops             = 4
)

// Spec is the declared surface of an API specification.
type Spec struct {
	// Format identifies the parsed document format: openapi3, swagger2 or
	// postman21.
	Format string `json:"format,omitempty"`
	// Title and Version are the document's info block, when present.
	Title   string `json:"title,omitempty"`
	Version string `json:"version,omitempty"`
	// BaseURLs are the absolute base URLs the document declares, in declaration
	// order, deduplicated.
	BaseURLs []string `json:"base_urls"`
	// Unresolved are declared base URLs that could not be turned into an
	// absolute address (a relative path, or an unresolved template variable),
	// kept so the caller can refuse or report them instead of ignoring them.
	Unresolved []string `json:"unresolved,omitempty"`
	// Operations are the declared path/method operations in deterministic order
	// (path, then fixed method order), bounded by the parse limit.
	Operations []Operation `json:"operations,omitempty"`
	// Truncated reports that at least one bound was hit while parsing
	// operations (operation count, parameters, tags, content types or an
	// oversized path), so the inventory is a partial view of the document.
	Truncated bool `json:"truncated,omitempty"`
	// UnresolvedRefs counts local parameter, request-body or path-item
	// references that could not be resolved; they are reported and ignored
	// rather than guessed.
	UnresolvedRefs int `json:"unresolved_refs,omitempty"`
}

// Parameter is one declared operation or path parameter after local reference
// resolution and path/operation merging. Operation-level declarations override
// path-level declarations with the same name and location.
type Parameter struct {
	Name     string `json:"name"`
	In       string `json:"in"`
	Required bool   `json:"required,omitempty"`
	Type     string `json:"type,omitempty"`
	Format   string `json:"format,omitempty"`
}

// Operation is one declared API operation. It describes what the specification
// says, not what the target does.
type Operation struct {
	Method              string      `json:"method"`
	Path                string      `json:"path"`
	OperationID         string      `json:"operation_id,omitempty"`
	Summary             string      `json:"summary,omitempty"`
	Tags                []string    `json:"tags,omitempty"`
	Deprecated          bool        `json:"deprecated,omitempty"`
	Parameters          []Parameter `json:"parameters,omitempty"`
	RequestContentTypes []string    `json:"request_content_types,omitempty"`
	SecuritySchemes     []string    `json:"security_schemes,omitempty"`
	AuthRequired        bool        `json:"auth_required"`
}

// Inventory is one persisted per-project API operation inventory. The raw
// specification text is not stored; only declared metadata and its SHA-256.
type Inventory struct {
	ID             string      `json:"id,omitempty"`
	ProjectID      string      `json:"project_id,omitempty"`
	ConversationID string      `json:"conversation_id,omitempty"`
	SourceKind     string      `json:"source_kind"`
	Source         string      `json:"source"`
	Format         string      `json:"format,omitempty"`
	SpecSHA256     string      `json:"spec_sha256"`
	Title          string      `json:"title,omitempty"`
	Version        string      `json:"version,omitempty"`
	BaseURLs       []string    `json:"base_urls"`
	Unresolved     []string    `json:"unresolved,omitempty"`
	OperationCount int         `json:"operation_count"`
	Truncated      bool        `json:"truncated,omitempty"`
	UnresolvedRefs int         `json:"unresolved_refs,omitempty"`
	IngestedAt     time.Time   `json:"ingested_at,omitempty"`
	Operations     []Operation `json:"operations,omitempty"`
}

// OperationFilter narrows a persisted API operation listing. Empty fields match
// everything; Path and Query are case-insensitive substring matches.
type OperationFilter struct {
	Method       string
	Path         string
	Query        string
	Tag          string
	AuthRequired *bool
}

// Load reads and parses an API specification file.
func Load(path string) (*Spec, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read API specification %s: %w", path, err)
	}
	spec, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return spec, nil
}

type document struct {
	OpenAPI string      `yaml:"openapi"`
	Swagger string      `yaml:"swagger"`
	Info    infoBlock   `yaml:"info"`
	Servers []serverObj `yaml:"servers"`
	Host    string      `yaml:"host"`
	// BasePath is Swagger 2.0 (the field name is version-specific).
	BasePath string   `yaml:"basePath"`
	Schemes  []string `yaml:"schemes"`
	// Paths maps a declared path to its path item; map keys are sorted before
	// parsing operations so the output is deterministic.
	Paths      map[string]rawPathItem `yaml:"paths"`
	Components struct {
		Parameters    map[string]rawParameter   `yaml:"parameters"`
		RequestBodies map[string]rawRequestBody `yaml:"requestBodies"`
	} `yaml:"components"`
	Parameters map[string]rawParameter `yaml:"parameters"`
	Consumes   []string                `yaml:"consumes"`
	Security   yaml.Node               `yaml:"security"`
}

type infoBlock struct {
	Title   string `yaml:"title"`
	Version string `yaml:"version"`
}

type serverObj struct {
	URL       string                 `yaml:"url"`
	Variables map[string]variableObj `yaml:"variables"`
}

type variableObj struct {
	Default string `yaml:"default"`
}

type rawPathItem struct {
	Ref        string         `yaml:"$ref"`
	Parameters []rawParameter `yaml:"parameters"`
	Get        *rawOperation  `yaml:"get"`
	Post       *rawOperation  `yaml:"post"`
	Put        *rawOperation  `yaml:"put"`
	Patch      *rawOperation  `yaml:"patch"`
	Delete     *rawOperation  `yaml:"delete"`
	Head       *rawOperation  `yaml:"head"`
	Options    *rawOperation  `yaml:"options"`
	Trace      *rawOperation  `yaml:"trace"`
}

type rawOperation struct {
	OperationID string          `yaml:"operationId"`
	Summary     string          `yaml:"summary"`
	Tags        []string        `yaml:"tags"`
	Deprecated  bool            `yaml:"deprecated"`
	Parameters  []rawParameter  `yaml:"parameters"`
	RequestBody *rawRequestBody `yaml:"requestBody"`
	Consumes    []string        `yaml:"consumes"`
	Security    yaml.Node       `yaml:"security"`
}

type rawRequestBody struct {
	Ref     string                    `yaml:"$ref"`
	Content map[string]rawMediaObject `yaml:"content"`
}

type rawMediaObject struct {
	Schema *rawSchema `yaml:"schema"`
}

type rawSchema struct {
	Type   string `yaml:"type"`
	Format string `yaml:"format"`
}

type rawParameter struct {
	Ref      string     `yaml:"$ref"`
	Name     string     `yaml:"name"`
	In       string     `yaml:"in"`
	Required bool       `yaml:"required"`
	Type     string     `yaml:"type"`
	Format   string     `yaml:"format"`
	Schema   *rawSchema `yaml:"schema"`
}

var methodOrder = []string{"get", "post", "put", "patch", "delete", "head", "options", "trace"}

// Parse reads an OpenAPI 3.x or Swagger 2.0 document (JSON or YAML) or a
// Postman Collection v2.1 JSON document and returns its declared base URLs and
// up to MaxOperationsHardCap operations.
func Parse(data []byte) (*Spec, error) {
	return ParseWithLimit(data, MaxOperationsHardCap)
}

// ParseWithLimit reads an OpenAPI 3.x, Swagger 2.0 or Postman Collection v2.1
// document and returns its declared base URLs and up to maxOperations
// operations. A non-positive limit uses MaxOperationsHardCap; a larger value is
// clamped to it.
func ParseWithLimit(data []byte, maxOperations int) (*Spec, error) {
	if spec, handled, err := tryParsePostman(data, maxOperations); handled {
		return spec, err
	}
	var doc document
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse API specification: %w", err)
	}
	if maxOperations <= 0 || maxOperations > MaxOperationsHardCap {
		maxOperations = MaxOperationsHardCap
	}
	spec := &Spec{Title: strings.TrimSpace(doc.Info.Title), Version: strings.TrimSpace(doc.Info.Version)}

	switch {
	case strings.HasPrefix(strings.TrimSpace(doc.OpenAPI), "3"):
		spec.Format = FormatOpenAPI3
		for _, s := range doc.Servers {
			spec.consider(resolveServerURL(s))
		}
	case strings.TrimSpace(doc.Swagger) == "2.0":
		spec.Format = FormatSwagger2
		host := strings.TrimSpace(doc.Host)
		if host == "" {
			spec.Unresolved = append(spec.Unresolved, "(swagger host is empty)")
			break
		}
		schemes := doc.Schemes
		if len(schemes) == 0 {
			schemes = []string{"https"}
		}
		basePath := strings.TrimSpace(doc.BasePath)
		for _, scheme := range schemes {
			spec.consider(fmt.Sprintf("%s://%s%s", strings.TrimSpace(scheme), host, basePath))
		}
	default:
		return nil, fmt.Errorf("not an OpenAPI 3.x, Swagger 2.0 or Postman Collection v2.1 document (found openapi=%q swagger=%q)", strings.TrimSpace(doc.OpenAPI), strings.TrimSpace(doc.Swagger))
	}

	ops, unresolvedRefs, truncated := parseOperations(&doc, maxOperations)
	spec.Operations = ops
	spec.UnresolvedRefs = unresolvedRefs
	spec.Truncated = truncated
	return spec, nil
}

type specParser struct {
	doc            *document
	unresolvedRefs int
	truncated      bool
}

func parseOperations(doc *document, maxOperations int) (ops []Operation, unresolvedRefs int, truncated bool) {
	parser := &specParser{doc: doc}
	paths := make([]string, 0, len(doc.Paths))
	for rawPath := range doc.Paths {
		paths = append(paths, rawPath)
	}
	sort.Strings(paths)

	for _, rawPath := range paths {
		pathKey := strings.TrimSpace(rawPath)
		if pathKey == "" || !strings.HasPrefix(pathKey, "/") {
			continue
		}
		if utf8.RuneCountInString(pathKey) > maxPathRunes {
			parser.truncated = true
			continue
		}
		item := doc.Paths[rawPath]
		if strings.TrimSpace(item.Ref) != "" {
			parser.unresolvedRefs++
			continue
		}
		pathParams := parser.normalizeParameters(item.Parameters)
		for _, method := range methodOrder {
			rawOp := operationForMethod(&item, method)
			if rawOp == nil {
				continue
			}
			if len(ops) >= maxOperations {
				parser.truncated = true
				return ops, parser.unresolvedRefs, parser.truncated
			}
			ops = append(ops, parser.buildOperation(strings.ToUpper(method), pathKey, pathParams, rawOp))
		}
	}
	return ops, parser.unresolvedRefs, parser.truncated
}

func operationForMethod(item *rawPathItem, method string) *rawOperation {
	switch method {
	case "get":
		return item.Get
	case "post":
		return item.Post
	case "put":
		return item.Put
	case "patch":
		return item.Patch
	case "delete":
		return item.Delete
	case "head":
		return item.Head
	case "options":
		return item.Options
	case "trace":
		return item.Trace
	default:
		return nil
	}
}

func (p *specParser) buildOperation(method, path string, pathParams []Parameter, raw *rawOperation) Operation {
	op := Operation{
		Method:      method,
		Path:        path,
		OperationID: clipRunes(collapseWhitespace(raw.OperationID), maxOperationIDRunes),
		Summary:     clipRunes(collapseWhitespace(raw.Summary), maxSummaryRunes),
		Deprecated:  raw.Deprecated,
	}
	op.Tags = normalizeTags(raw.Tags, &p.truncated)
	opParams := p.normalizeParameters(raw.Parameters)
	op.Parameters = mergeParameters(pathParams, opParams, &p.truncated)
	op.RequestContentTypes = p.requestContentTypes(raw, op.Parameters)
	op.SecuritySchemes, op.AuthRequired = p.effectiveSecurity(raw)
	return op
}

func normalizeTags(raw []string, truncated *bool) []string {
	if len(raw) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, tag := range raw {
		tag = clipRunes(collapseWhitespace(tag), maxTagRunes)
		if tag == "" || seen[tag] {
			continue
		}
		if len(out) >= maxTagsPerOperation {
			*truncated = true
			break
		}
		seen[tag] = true
		out = append(out, tag)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (p *specParser) normalizeParameters(raws []rawParameter) []Parameter {
	if len(raws) == 0 {
		return nil
	}
	out := make([]Parameter, 0, len(raws))
	seen := make(map[string]bool, len(raws))
	for _, raw := range raws {
		resolved, ok := p.resolveParameter(raw)
		if !ok {
			continue
		}
		name := clipRunes(strings.TrimSpace(resolved.Name), maxParamNameRunes)
		location := strings.ToLower(strings.TrimSpace(resolved.In))
		if name == "" || location == "" {
			continue
		}
		key := name + "\x00" + location
		if seen[key] {
			continue
		}
		if len(out) >= maxParametersPerOp {
			p.truncated = true
			break
		}
		seen[key] = true
		param := Parameter{
			Name:     name,
			In:       location,
			Required: resolved.Required,
		}
		param.Type = normalizeSchemaField(resolved.Type, resolved.Schema, true)
		param.Format = normalizeSchemaField(resolved.Format, resolved.Schema, false)
		out = append(out, param)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func normalizeSchemaField(direct string, schema *rawSchema, wantType bool) string {
	value := direct
	if strings.TrimSpace(value) == "" && schema != nil {
		if wantType {
			value = schema.Type
		} else {
			value = schema.Format
		}
	}
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return ""
	}
	return clipRunes(value, maxParamTypeRunes)
}

func (p *specParser) resolveParameter(raw rawParameter) (rawParameter, bool) {
	current := raw
	for hop := 0; hop <= maxRefHops; hop++ {
		ref := strings.TrimSpace(current.Ref)
		if ref == "" {
			return current, true
		}
		next, ok := p.lookupParameterRef(ref)
		if !ok {
			p.unresolvedRefs++
			return rawParameter{}, false
		}
		current = next
	}
	p.unresolvedRefs++
	return rawParameter{}, false
}

func (p *specParser) lookupParameterRef(ref string) (rawParameter, bool) {
	if !strings.HasPrefix(ref, "#/") {
		return rawParameter{}, false
	}
	parts := strings.Split(strings.TrimPrefix(ref, "#/"), "/")
	for i := range parts {
		parts[i] = strings.ReplaceAll(strings.ReplaceAll(parts[i], "~1", "/"), "~0", "~")
	}
	switch {
	case len(parts) == 3 && parts[0] == "components" && parts[1] == "parameters":
		v, ok := p.doc.Components.Parameters[parts[2]]
		return v, ok
	case len(parts) == 2 && parts[0] == "parameters":
		v, ok := p.doc.Parameters[parts[1]]
		return v, ok
	default:
		return rawParameter{}, false
	}
}

func mergeParameters(pathParams, opParams []Parameter, truncated *bool) []Parameter {
	if len(pathParams) == 0 && len(opParams) == 0 {
		return nil
	}
	out := make([]Parameter, 0, len(pathParams)+len(opParams))
	index := make(map[string]int, len(pathParams)+len(opParams))
	add := func(params []Parameter) {
		for _, param := range params {
			key := param.Name + "\x00" + param.In
			if idx, ok := index[key]; ok {
				out[idx] = param
				continue
			}
			if len(out) >= maxParametersPerOp {
				*truncated = true
				continue
			}
			index[key] = len(out)
			out = append(out, param)
		}
	}
	add(pathParams)
	add(opParams)
	if len(out) == 0 {
		return nil
	}
	return out
}

func (p *specParser) requestContentTypes(raw *rawOperation, params []Parameter) []string {
	openAPI3 := strings.HasPrefix(strings.TrimSpace(p.doc.OpenAPI), "3")
	if openAPI3 {
		body, ok := p.resolveRequestBody(raw.RequestBody)
		if !ok || body == nil {
			return nil
		}
		keys := make([]string, 0, len(body.Content))
		for contentType := range body.Content {
			keys = append(keys, contentType)
		}
		sort.Strings(keys)
		return boundedContentTypes(keys, &p.truncated)
	}
	hasBody := false
	for _, param := range params {
		if param.In == "body" || param.In == "formdata" {
			hasBody = true
			break
		}
	}
	if !hasBody {
		return nil
	}
	consumes := raw.Consumes
	if len(consumes) == 0 {
		consumes = p.doc.Consumes
	}
	return boundedContentTypes(consumes, &p.truncated)
}

func boundedContentTypes(raw []string, truncated *bool) []string {
	if len(raw) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, value := range raw {
		value = clipRunes(strings.ToLower(strings.TrimSpace(value)), maxContentTypeRunes)
		if value == "" || seen[value] {
			continue
		}
		if len(out) >= maxContentTypesPerOp {
			*truncated = true
			break
		}
		seen[value] = true
		out = append(out, value)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (p *specParser) resolveRequestBody(raw *rawRequestBody) (*rawRequestBody, bool) {
	if raw == nil {
		return nil, true
	}
	current := raw
	for hop := 0; hop <= maxRefHops; hop++ {
		ref := strings.TrimSpace(current.Ref)
		if ref == "" {
			return current, true
		}
		if !strings.HasPrefix(ref, "#/") {
			p.unresolvedRefs++
			return nil, false
		}
		parts := strings.Split(strings.TrimPrefix(ref, "#/"), "/")
		for i := range parts {
			parts[i] = strings.ReplaceAll(strings.ReplaceAll(parts[i], "~1", "/"), "~0", "~")
		}
		if len(parts) != 3 || parts[0] != "components" || parts[1] != "requestBodies" {
			p.unresolvedRefs++
			return nil, false
		}
		next, ok := p.doc.Components.RequestBodies[parts[2]]
		if !ok {
			p.unresolvedRefs++
			return nil, false
		}
		current = &next
	}
	p.unresolvedRefs++
	return nil, false
}

func (p *specParser) effectiveSecurity(raw *rawOperation) ([]string, bool) {
	if raw.Security.Kind != 0 {
		return securityFromNode(raw.Security)
	}
	if p.doc.Security.Kind != 0 {
		return securityFromNode(p.doc.Security)
	}
	return nil, false
}

// securityFromNode interprets an OpenAPI/Swagger security requirement list.
// An explicitly empty list (or an empty requirement object) permits anonymous
// access and therefore does not make authentication required; a requirement is
// reported as required only when every declared alternative names at least one
// scheme.
func securityFromNode(node yaml.Node) ([]string, bool) {
	if node.Kind == yaml.DocumentNode && len(node.Content) > 0 {
		node = *node.Content[0]
	}
	if node.Kind != yaml.SequenceNode {
		return nil, false
	}
	seen := make(map[string]bool)
	allRequireScheme := len(node.Content) > 0
	for _, requirement := range node.Content {
		if requirement.Kind != yaml.MappingNode {
			allRequireScheme = false
			continue
		}
		hasScheme := false
		for i := 0; i+1 < len(requirement.Content); i += 2 {
			name := clipRunes(strings.TrimSpace(requirement.Content[i].Value), maxSecuritySchemeRunes)
			if name != "" {
				seen[name] = true
				hasScheme = true
			}
		}
		if !hasScheme {
			allRequireScheme = false
		}
	}
	if len(seen) == 0 {
		return nil, false
	}
	out := make([]string, 0, len(seen))
	for name := range seen {
		out = append(out, name)
	}
	sort.Strings(out)
	if len(out) > maxSecuritySchemes {
		out = out[:maxSecuritySchemes]
	}
	return out, allRequireScheme
}

func collapseWhitespace(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func clipRunes(s string, limit int) string {
	if limit <= 0 || len(s) <= limit {
		return s
	}
	if utf8.RuneCountInString(s) <= limit {
		return s
	}
	runes := []rune(s)
	if len(runes) > limit {
		return string(runes[:limit])
	}
	return s
}

// consider classifies a candidate base URL as absolute (usable) or unresolved.
func (s *Spec) consider(candidate string) {
	candidate = strings.TrimSpace(candidate)
	if candidate == "" {
		return
	}
	if isAbsoluteHTTPURL(candidate) {
		if !contains(s.BaseURLs, candidate) {
			s.BaseURLs = append(s.BaseURLs, candidate)
		}
		return
	}
	if !contains(s.Unresolved, candidate) {
		s.Unresolved = append(s.Unresolved, candidate)
	}
}

// resolveServerURL substitutes OpenAPI server variable defaults into a server
// URL, leaving any variable without a default in place (which then fails the
// absolute-URL check and is reported as unresolved).
func resolveServerURL(s serverObj) string {
	out := strings.TrimSpace(s.URL)
	if out == "" {
		return ""
	}
	for name, v := range s.Variables {
		if def := strings.TrimSpace(v.Default); def != "" {
			out = strings.ReplaceAll(out, "{"+name+"}", def)
		}
	}
	return out
}

// isAbsoluteHTTPURL reports whether raw is an absolute http/https URL with a host.
func isAbsoluteHTTPURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return false
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
		return true
	default:
		return false
	}
}

func contains(list []string, value string) bool {
	for _, v := range list {
		if v == value {
			return true
		}
	}
	return false
}
