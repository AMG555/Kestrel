package apispec

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
)

// Spec format identifiers recorded on parsed specifications and persisted
// inventories.
const (
	FormatOpenAPI3  = "openapi3"
	FormatSwagger2  = "swagger2"
	FormatPostman21 = "postman21"
)

const (
	maxPostmanFolderDepth  = 32
	maxPostmanItemsVisited = 10000
	maxPostmanVariables    = 512
	maxPostmanTitleRunes   = 300
	maxPostmanVersionRunes = 100
	postman21SchemaSuffix  = "/collection/v2.1.0/collection.json"
)

type postmanCollection struct {
	Info     postmanInfo       `json:"info"`
	Item     []postmanItem     `json:"item"`
	Auth     *postmanAuth      `json:"auth"`
	Variable []postmanVariable `json:"variable"`
}

type postmanInfo struct {
	Name    flexString      `json:"name"`
	Schema  flexString      `json:"schema"`
	Version json.RawMessage `json:"version"`
}

type postmanItem struct {
	Name    flexString      `json:"name"`
	Item    []postmanItem   `json:"item"`
	Request json.RawMessage `json:"request"`
	Auth    *postmanAuth    `json:"auth"`
}

type postmanAuth struct {
	Type flexString `json:"type"`
}

type postmanVariable struct {
	Key      flexString `json:"key"`
	Value    flexString `json:"value"`
	Disabled bool       `json:"disabled"`
}

type postmanRequest struct {
	Method      flexString      `json:"method"`
	Header      []postmanHeader `json:"header"`
	Body        *postmanBody    `json:"body"`
	URL         json.RawMessage `json:"url"`
	Auth        *postmanAuth    `json:"auth"`
	Description json.RawMessage `json:"description"`
}

type postmanHeader struct {
	Key      flexString `json:"key"`
	Value    flexString `json:"value"`
	Disabled bool       `json:"disabled"`
}

type postmanBody struct {
	Mode       flexString          `json:"mode"`
	Raw        string              `json:"raw"`
	Options    *postmanBodyOptions `json:"options"`
	URLEncoded []postmanBodyField  `json:"urlencoded"`
	FormData   []postmanBodyField  `json:"formdata"`
}

type postmanBodyOptions struct {
	Raw postmanRawBodyOptions `json:"raw"`
}

type postmanRawBodyOptions struct {
	Language flexString `json:"language"`
}

type postmanBodyField struct {
	Key      flexString `json:"key"`
	Type     flexString `json:"type"`
	Disabled bool       `json:"disabled"`
}

type postmanURL struct {
	Raw      flexString      `json:"raw"`
	Protocol flexString      `json:"protocol"`
	Host     stringOrList    `json:"host"`
	Port     flexString      `json:"port"`
	Path     stringOrList    `json:"path"`
	Query    *[]postmanQuery `json:"query"`
}

type postmanQuery struct {
	Key      flexString `json:"key"`
	Disabled bool       `json:"disabled"`
}

// flexString accepts the JSON string scalars Postman collections use, and
// tolerates numeric or boolean scalar values where exporters write them.
type flexString string

// UnmarshalJSON implements json.Unmarshaler.
func (f *flexString) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*f = ""
		return nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		*f = flexString(s)
		return nil
	}
	if bytes.Equal(trimmed, []byte("true")) || bytes.Equal(trimmed, []byte("false")) {
		*f = flexString(trimmed)
		return nil
	}
	var n json.Number
	if err := json.Unmarshal(trimmed, &n); err == nil {
		*f = flexString(n.String())
		return nil
	}
	return fmt.Errorf("expected a string or scalar value")
}

// stringOrList accepts either a JSON string or an array of strings. Postman
// encodes structured URL hosts and paths both ways.
type stringOrList []string

// UnmarshalJSON implements json.Unmarshaler.
func (s *stringOrList) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*s = nil
		return nil
	}
	if trimmed[0] == '[' {
		var values []flexString
		if err := json.Unmarshal(trimmed, &values); err != nil {
			return err
		}
		out := make([]string, 0, len(values))
		for _, v := range values {
			out = append(out, string(v))
		}
		*s = out
		return nil
	}
	var value flexString
	if err := value.UnmarshalJSON(trimmed); err != nil {
		return err
	}
	*s = []string{string(value)}
	return nil
}

type postmanEnvelope struct {
	Info struct {
		Name   flexString `json:"name"`
		Schema flexString `json:"schema"`
	} `json:"info"`
}

type postmanURLResolution struct {
	base       string
	baseOK     bool
	unresolved string
	path       string
	queryKeys  []string
}

type postmanParser struct {
	col       *postmanCollection
	vars      map[string]string
	maxOps    int
	ops       []Operation
	seen      map[string]bool
	spec      *Spec
	truncated bool
	visited   int
	stop      bool
}

// tryParsePostman returns handled=true when data is a Postman Collection JSON
// document (including unsupported collection schema versions, which return an
// explicit error), so ParseWithLimit does not silently treat it as OpenAPI.
func tryParsePostman(data []byte, maxOperations int) (spec *Spec, handled bool, err error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, false, nil
	}
	var env postmanEnvelope
	if err := json.Unmarshal(trimmed, &env); err != nil {
		return nil, false, nil
	}
	schema := strings.TrimSpace(string(env.Info.Schema))
	if schema == "" {
		return nil, false, nil
	}
	if isPostman21Schema(schema) {
		spec, err := parsePostmanCollectionWithLimit(trimmed, maxOperations)
		return spec, true, err
	}
	lowered := strings.ToLower(schema)
	if strings.Contains(lowered, "postman") || strings.Contains(lowered, "/collection/") {
		return nil, true, fmt.Errorf("unsupported Postman collection schema %q (only Postman Collection v2.1 is supported)", postmanSanitizedCandidate(schema))
	}
	return nil, false, nil
}

func isPostman21Schema(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return false
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
	default:
		return false
	}
	return strings.HasSuffix(strings.ToLower(strings.TrimSuffix(u.Path, "/")), postman21SchemaSuffix)
}

func parsePostmanCollectionWithLimit(data []byte, maxOperations int) (*Spec, error) {
	if maxOperations <= 0 || maxOperations > MaxOperationsHardCap {
		maxOperations = MaxOperationsHardCap
	}
	var col postmanCollection
	if err := json.Unmarshal(data, &col); err != nil {
		return nil, fmt.Errorf("parse Postman collection: %w", err)
	}
	title := clipRunes(collapseWhitespace(string(col.Info.Name)), maxPostmanTitleRunes)
	if title == "" {
		return nil, fmt.Errorf("parse Postman collection: info.name is required")
	}
	spec := &Spec{
		Format:  FormatPostman21,
		Title:   title,
		Version: parsePostmanVersion(col.Info.Version),
	}
	parser := &postmanParser{
		col:    &col,
		maxOps: maxOperations,
		seen:   make(map[string]bool),
		spec:   spec,
	}
	parser.vars, parser.truncated = postmanVariables(col.Variable)
	inheritedAuth := ""
	if col.Auth != nil {
		inheritedAuth = normalizePostmanAuthType(col.Auth)
	}
	if err := parser.walk(col.Item, nil, inheritedAuth, 0); err != nil {
		return nil, err
	}
	sort.SliceStable(parser.ops, func(i, j int) bool {
		if parser.ops[i].Path != parser.ops[j].Path {
			return parser.ops[i].Path < parser.ops[j].Path
		}
		return postmanMethodRank(parser.ops[i].Method) < postmanMethodRank(parser.ops[j].Method)
	})
	spec.Operations = parser.ops
	spec.Truncated = parser.truncated
	return spec, nil
}

func postmanVariables(raw []postmanVariable) (map[string]string, bool) {
	truncated := len(raw) > maxPostmanVariables
	vars := make(map[string]string, len(raw))
	for i, v := range raw {
		if i >= maxPostmanVariables {
			break
		}
		if v.Disabled {
			continue
		}
		key := strings.TrimSpace(string(v.Key))
		if key == "" {
			continue
		}
		if _, exists := vars[key]; exists {
			continue
		}
		vars[key] = string(v.Value)
	}
	return vars, truncated
}

func parsePostmanVersion(raw json.RawMessage) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return ""
	}
	if trimmed[0] == '"' {
		var value string
		if err := json.Unmarshal(trimmed, &value); err == nil {
			return clipRunes(collapseWhitespace(value), maxPostmanVersionRunes)
		}
		return ""
	}
	var obj struct {
		Major flexString `json:"major"`
		Minor flexString `json:"minor"`
		Patch flexString `json:"patch"`
	}
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return ""
	}
	parts := make([]string, 0, 3)
	for _, part := range []flexString{obj.Major, obj.Minor, obj.Patch} {
		value := strings.TrimSpace(string(part))
		if value == "" {
			break
		}
		parts = append(parts, value)
	}
	if len(parts) == 0 {
		return ""
	}
	return clipRunes(strings.Join(parts, "."), maxPostmanVersionRunes)
}

func (p *postmanParser) walk(items []postmanItem, folderTags []string, inheritedAuth string, depth int) error {
	if depth > maxPostmanFolderDepth {
		p.truncated = true
		return nil
	}
	for _, item := range items {
		if p.stop {
			return nil
		}
		if p.visited >= maxPostmanItemsVisited {
			p.truncated = true
			return nil
		}
		p.visited++
		name := strings.TrimSpace(string(item.Name))
		nextTags := folderTags
		if len(item.Item) > 0 && name != "" {
			nextTags = append(append([]string{}, folderTags...), name)
		}
		nextAuth := inheritedAuth
		if item.Auth != nil {
			if authType := normalizePostmanAuthType(item.Auth); authType != "" {
				nextAuth = authType
			}
		}
		if hasPostmanRequest(item.Request) {
			req, err := decodePostmanRequest(item.Request)
			if err != nil {
				return fmt.Errorf("parse Postman collection item %q: %w", clipRunes(collapseWhitespace(name), maxSummaryRunes), err)
			}
			if err := p.addRequest(name, folderTags, req, nextAuth); err != nil {
				return err
			}
		}
		if len(item.Item) > 0 {
			if err := p.walk(item.Item, nextTags, nextAuth, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

func hasPostmanRequest(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null"))
}

func decodePostmanRequest(raw json.RawMessage) (postmanRequest, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && trimmed[0] == '"' {
		var rawURL string
		if err := json.Unmarshal(trimmed, &rawURL); err != nil {
			return postmanRequest{}, err
		}
		urlJSON, err := json.Marshal(rawURL)
		if err != nil {
			return postmanRequest{}, err
		}
		return postmanRequest{URL: urlJSON}, nil
	}
	var req postmanRequest
	if err := json.Unmarshal(trimmed, &req); err != nil {
		return postmanRequest{}, err
	}
	return req, nil
}

func decodePostmanURL(raw json.RawMessage) (postmanURL, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return postmanURL{}, nil
	}
	if trimmed[0] == '"' {
		var rawURL string
		if err := json.Unmarshal(trimmed, &rawURL); err != nil {
			return postmanURL{}, err
		}
		return postmanURL{Raw: flexString(rawURL)}, nil
	}
	var parsed postmanURL
	if err := json.Unmarshal(trimmed, &parsed); err != nil {
		return postmanURL{}, err
	}
	return parsed, nil
}

func normalizePostmanAuthType(auth *postmanAuth) string {
	if auth == nil {
		return ""
	}
	value := strings.ToLower(strings.TrimSpace(string(auth.Type)))
	if value == "" {
		return ""
	}
	return clipRunes(value, maxSecuritySchemeRunes)
}

func (p *postmanParser) addRequest(itemName string, folderTags []string, req postmanRequest, inheritedAuth string) error {
	method := strings.ToUpper(strings.TrimSpace(string(req.Method)))
	if method == "" {
		method = "GET"
	}
	if !IsHTTPMethod(method) {
		p.truncated = true
		return nil
	}
	rawURL, err := decodePostmanURL(req.URL)
	if err != nil {
		return fmt.Errorf("parse Postman collection request %q URL: %w", clipRunes(collapseWhitespace(itemName), maxSummaryRunes), err)
	}
	if strings.TrimSpace(string(rawURL.Raw)) == "" && len(rawURL.Host) == 0 {
		p.truncated = true
		return nil
	}
	resolution := p.resolveURL(rawURL)
	if resolution.base != "" {
		p.spec.consider(resolution.base)
	} else if resolution.unresolved != "" {
		p.spec.consider(resolution.unresolved)
	}
	path := normalizePostmanPath(resolution.path)
	if path == "" {
		p.truncated = true
		return nil
	}
	if len([]rune(path)) > maxPathRunes {
		p.truncated = true
		return nil
	}

	params := p.buildParameters(path, resolution.queryKeys, req.Body)
	contentTypes := p.requestContentTypes(req.Body, req.Header)
	authRequired, schemes := resolvePostmanAuth(req, inheritedAuth)

	op := Operation{
		Method:              method,
		Path:                path,
		Summary:             postmanSummary(itemName, req.Description),
		Tags:                normalizeTags(folderTags, &p.truncated),
		Parameters:          params,
		RequestContentTypes: contentTypes,
		SecuritySchemes:     schemes,
		AuthRequired:        authRequired,
	}
	key := op.Key()
	if p.seen[key] {
		p.truncated = true
		return nil
	}
	if len(p.ops) >= p.maxOps {
		p.truncated = true
		p.stop = true
		return nil
	}
	p.seen[key] = true
	p.ops = append(p.ops, op)
	return nil
}

func (p *postmanParser) resolveURL(u postmanURL) postmanURLResolution {
	raw := strings.TrimSpace(string(u.Raw))
	var out postmanURLResolution

	if len(u.Host) > 0 {
		out.base, out.baseOK, out.unresolved = p.resolveStructuredBase(u, raw)
		if out.baseOK {
			out.base = postmanSanitizeBaseURL(out.base)
			if out.base == "" {
				out.baseOK = false
				out.unresolved = postmanSanitizedCandidate(strings.Join(u.Host, "."))
			}
		}
		if path := postmanPathField(u.Path); path != "" {
			out.path = path
		} else {
			out.path, _ = postmanRawPathAndQuery(raw)
		}
		out.queryKeys = p.queryKeys(u.Query, raw)
		return out
	}

	out = p.resolveRawURL(raw)
	out.queryKeys = p.queryKeys(u.Query, raw)
	return out
}

func (p *postmanParser) resolveStructuredBase(u postmanURL, raw string) (base string, ok bool, unresolved string) {
	hostValue := strings.Join(trimPostmanParts(u.Host), ".")
	resolvedHost, hostOK := substitutePostmanVariables(hostValue, p.vars)
	protocol := strings.TrimSpace(string(u.Protocol))
	if protocol == "" {
		if fromRaw, ok := postmanRawScheme(raw); ok {
			protocol = fromRaw
		}
	}
	resolvedProtocol, protoOK := substitutePostmanVariables(protocol, p.vars)
	resolvedPort, portOK := substitutePostmanVariables(strings.TrimSpace(string(u.Port)), p.vars)
	if !hostOK || strings.TrimSpace(resolvedHost) == "" {
		candidate := hostValue
		if protocol != "" {
			candidate = protocol + "://" + candidate
		}
		return "", false, postmanSanitizedCandidate(candidate)
	}
	if strings.Contains(resolvedHost, "://") {
		return resolvedHost, true, ""
	}
	if !protoOK || !portOK {
		return "", false, postmanSanitizedCandidate(hostValue)
	}
	resolvedProtocol = strings.ToLower(strings.TrimSpace(resolvedProtocol))
	if resolvedProtocol != "http" && resolvedProtocol != "https" {
		return "", false, postmanSanitizedCandidate(hostValue)
	}
	hostPort := strings.TrimSpace(resolvedHost)
	if resolvedPort != "" && !strings.HasSuffix(hostPort, ":"+resolvedPort) {
		hostPort += ":" + resolvedPort
	}
	return resolvedProtocol + "://" + hostPort, true, ""
}

func (p *postmanParser) resolveRawURL(raw string) postmanURLResolution {
	path, rawQuery := postmanRawPathAndQuery(raw)
	out := postmanURLResolution{path: path}
	rawQueryKeys := postmanQueryKeys(rawQuery)

	// A scheme may itself be a collection variable ({{protocol}}://...). When
	// the raw URL has an explicit or resolvable scheme before any path or
	// query, parse the authority as a base URL.
	if schemeIdx := strings.Index(raw, "://"); schemeIdx > 0 {
		schemeRaw := raw[:schemeIdx]
		if !strings.ContainsAny(schemeRaw, "/?# \t\r\n") {
			resolvedScheme, schemeOK := substitutePostmanVariables(schemeRaw, p.vars)
			scheme := strings.ToLower(strings.TrimSpace(resolvedScheme))
			rest := raw[schemeIdx+3:]
			authEnd := len(rest)
			if idx := strings.IndexAny(rest, "/?#"); idx >= 0 {
				authEnd = idx
			}
			authority := rest[:authEnd]
			if schemeOK && (scheme == "http" || scheme == "https") {
				resolvedAuthority, ok := substitutePostmanVariables(authority, p.vars)
				if ok && strings.TrimSpace(resolvedAuthority) != "" {
					if base := postmanSanitizeBaseURL(scheme + "://" + resolvedAuthority); base != "" {
						out.base = base
						out.baseOK = true
						out.queryKeys = rawQueryKeys
						return out
					}
				}
				out.unresolved = postmanSanitizedCandidate(scheme + "://" + authority)
				out.queryKeys = rawQueryKeys
				return out
			}
			out.unresolved = postmanSanitizedCandidate(schemeRaw + "://" + authority)
			out.queryKeys = rawQueryKeys
			return out
		}
	}

	if startsWithPostmanVariable(raw) {
		name, end := postmanLeadingVariable(raw)
		value := strings.TrimSpace(p.vars[name])
		suffix := strings.TrimSpace(raw[end:])
		if value != "" && strings.Contains(value, "://") {
			base := postmanSanitizeBaseURL(value)
			if base != "" && (suffix == "" || strings.HasPrefix(suffix, "/") || strings.HasPrefix(suffix, "?") || strings.HasPrefix(suffix, "#")) {
				out.base = base
				out.baseOK = true
				if suffix == "" || strings.HasPrefix(suffix, "?") || strings.HasPrefix(suffix, "#") {
					out.path = "/"
				}
				out.queryKeys = rawQueryKeys
				return out
			}
		}
		out.unresolved = postmanSanitizedCandidate("{{" + name + "}}")
		out.queryKeys = rawQueryKeys
		return out
	}

	out.unresolved = postmanSanitizedCandidate(path)
	if out.unresolved == "" {
		out.unresolved = postmanSanitizedCandidate(raw)
	}
	out.queryKeys = rawQueryKeys
	return out
}

func (p *postmanParser) queryKeys(list *[]postmanQuery, raw string) []string {
	if list != nil {
		keys := make([]string, 0, len(*list))
		for _, q := range *list {
			if q.Disabled {
				continue
			}
			key := strings.TrimSpace(string(q.Key))
			if key == "" || contains(keys, key) {
				continue
			}
			keys = append(keys, key)
		}
		return keys
	}
	_, rawQuery := postmanRawPathAndQuery(raw)
	return postmanQueryKeys(rawQuery)
}

func (p *postmanParser) buildParameters(path string, queryKeys []string, body *postmanBody) []Parameter {
	out := make([]Parameter, 0, maxParametersPerOp)
	seen := make(map[string]bool)
	add := func(param Parameter) {
		param.Name = clipRunes(collapseWhitespace(param.Name), maxParamNameRunes)
		if param.Name == "" || param.In == "" {
			return
		}
		key := param.Name + "\x00" + param.In
		if seen[key] {
			return
		}
		if len(out) >= maxParametersPerOp {
			p.truncated = true
			return
		}
		seen[key] = true
		out = append(out, param)
	}
	for _, name := range pathTemplateParameters(path) {
		add(Parameter{Name: name, In: "path", Required: true, Type: "string"})
	}
	for _, key := range queryKeys {
		add(Parameter{Name: key, In: "query", Type: "string"})
	}
	if body != nil {
		mode := postmanBodyMode(body)
		var fields []postmanBodyField
		switch mode {
		case "urlencoded":
			fields = body.URLEncoded
		case "formdata":
			fields = body.FormData
		}
		for _, field := range fields {
			if field.Disabled {
				continue
			}
			param := Parameter{Name: string(field.Key), In: "formdata", Type: "string"}
			if strings.EqualFold(strings.TrimSpace(string(field.Type)), "file") {
				param.Type = "file"
			}
			add(param)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (p *postmanParser) requestContentTypes(body *postmanBody, headers []postmanHeader) []string {
	if body == nil {
		return nil
	}
	mode := postmanBodyMode(body)
	if mode == "" {
		return nil
	}
	contentType := postmanContentTypeHeader(headers)
	switch mode {
	case "raw":
		if contentType == "" && body.Options != nil {
			contentType = postmanRawLanguageContentType(string(body.Options.Raw.Language))
		}
		if contentType == "" {
			contentType = "text/plain"
		}
		return boundedContentTypes([]string{contentType}, &p.truncated)
	case "urlencoded":
		if contentType == "" {
			contentType = "application/x-www-form-urlencoded"
		}
		return boundedContentTypes([]string{contentType}, &p.truncated)
	case "formdata":
		if contentType == "" {
			contentType = "multipart/form-data"
		}
		return boundedContentTypes([]string{contentType}, &p.truncated)
	case "graphql":
		if contentType == "" {
			contentType = "application/json"
		}
		return boundedContentTypes([]string{contentType}, &p.truncated)
	case "file":
		if contentType == "" {
			contentType = "application/octet-stream"
		}
		return boundedContentTypes([]string{contentType}, &p.truncated)
	default:
		if contentType != "" {
			return boundedContentTypes([]string{contentType}, &p.truncated)
		}
		return nil
	}
}

func postmanBodyMode(body *postmanBody) string {
	if body == nil {
		return ""
	}
	mode := strings.ToLower(strings.TrimSpace(string(body.Mode)))
	if mode != "" {
		return mode
	}
	switch {
	case strings.TrimSpace(body.Raw) != "":
		return "raw"
	case len(body.URLEncoded) > 0:
		return "urlencoded"
	case len(body.FormData) > 0:
		return "formdata"
	default:
		return ""
	}
}

func postmanContentTypeHeader(headers []postmanHeader) string {
	for _, h := range headers {
		if h.Disabled {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(string(h.Key)), "Content-Type") {
			return strings.TrimSpace(string(h.Value))
		}
	}
	return ""
}

func postmanRawLanguageContentType(language string) string {
	switch strings.ToLower(strings.TrimSpace(language)) {
	case "json":
		return "application/json"
	case "xml":
		return "application/xml"
	case "html":
		return "text/html"
	case "javascript":
		return "application/javascript"
	case "text":
		return "text/plain"
	case "graphql":
		return "application/json"
	case "yaml":
		return "application/yaml"
	default:
		return ""
	}
}

func resolvePostmanAuth(req postmanRequest, inheritedAuth string) (required bool, schemes []string) {
	authType := inheritedAuth
	explicit := false
	if req.Auth != nil {
		if declared := normalizePostmanAuthType(req.Auth); declared != "" {
			authType = declared
			explicit = true
		}
	}
	if authType == "noauth" {
		return false, nil
	}
	if authType != "" {
		return true, []string{authType}
	}
	if !explicit && postmanHasAuthorizationHeader(req.Header) {
		return true, []string{"authorization_header"}
	}
	return false, nil
}

func postmanHasAuthorizationHeader(headers []postmanHeader) bool {
	for _, h := range headers {
		if h.Disabled {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(string(h.Key)), "Authorization") {
			return true
		}
	}
	return false
}

func postmanPathField(path stringOrList) string {
	if len(path) == 0 {
		return ""
	}
	if len(path) == 1 {
		return strings.TrimSpace(path[0])
	}
	parts := make([]string, 0, len(path))
	for _, part := range path {
		part = strings.Trim(strings.TrimSpace(part), "/")
		if part != "" {
			parts = append(parts, part)
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return "/" + strings.Join(parts, "/")
}

func trimPostmanParts(parts stringOrList) []string {
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func normalizePostmanPath(path string) string {
	path = strings.TrimSpace(path)
	if idx := strings.IndexAny(path, "?#"); idx >= 0 {
		path = path[:idx]
	}
	if path == "" {
		return "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	path = replacePostmanTemplateVariables(path)
	segments := strings.Split(path, "/")
	for i, segment := range segments {
		if strings.HasPrefix(segment, ":") && len(segment) > 1 {
			segments[i] = "{" + segment[1:] + "}"
		}
	}
	path = strings.Join(segments, "/")
	if path == "" {
		return "/"
	}
	return path
}

func replacePostmanTemplateVariables(path string) string {
	var b strings.Builder
	rest := path
	for {
		start := strings.Index(rest, "{{")
		if start < 0 {
			b.WriteString(rest)
			break
		}
		endRel := strings.Index(rest[start+2:], "}}")
		if endRel < 0 {
			b.WriteString(rest)
			break
		}
		b.WriteString(rest[:start])
		name := strings.TrimSpace(rest[start+2 : start+2+endRel])
		if name != "" {
			b.WriteString("{" + name + "}")
		}
		rest = rest[start+2+endRel+2:]
	}
	return b.String()
}

func postmanRawPathAndQuery(raw string) (path, rawQuery string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", ""
	}
	if idx := strings.IndexByte(raw, '#'); idx >= 0 {
		raw = raw[:idx]
	}
	if idx := strings.IndexByte(raw, '?'); idx >= 0 {
		rawQuery = raw[idx+1:]
		raw = raw[:idx]
	}
	if idx := strings.Index(raw, "://"); idx >= 0 {
		rest := raw[idx+3:]
		if slash := strings.IndexByte(rest, '/'); slash >= 0 {
			return rest[slash:], rawQuery
		}
		return "/", rawQuery
	}
	if startsWithPostmanVariable(raw) {
		_, end := postmanLeadingVariable(raw)
		suffix := strings.TrimSpace(raw[end:])
		if suffix == "" {
			return "/", rawQuery
		}
		if strings.HasPrefix(suffix, "/") {
			return suffix, rawQuery
		}
		return "/" + suffix, rawQuery
	}
	if strings.HasPrefix(raw, "/") {
		return raw, rawQuery
	}
	return "/" + raw, rawQuery
}

func postmanQueryKeys(rawQuery string) []string {
	rawQuery = strings.TrimSpace(rawQuery)
	if rawQuery == "" {
		return nil
	}
	keys := make([]string, 0)
	for _, part := range strings.Split(rawQuery, "&") {
		key := part
		if idx := strings.IndexByte(key, '='); idx >= 0 {
			key = key[:idx]
		}
		key = strings.TrimSpace(key)
		if key == "" {
			continue
		}
		if decoded, err := url.QueryUnescape(key); err == nil {
			key = decoded
		}
		if !contains(keys, key) {
			keys = append(keys, key)
		}
	}
	if len(keys) == 0 {
		return nil
	}
	return keys
}

func startsWithPostmanVariable(raw string) bool {
	return strings.HasPrefix(strings.TrimSpace(raw), "{{")
}

func postmanLeadingVariable(raw string) (name string, end int) {
	raw = strings.TrimSpace(raw)
	endRel := strings.Index(raw[2:], "}}")
	if endRel < 0 {
		return "", len(raw)
	}
	end = 2 + endRel + 2
	return strings.TrimSpace(raw[2 : 2+endRel]), end
}

func substitutePostmanVariables(input string, vars map[string]string) (string, bool) {
	var b strings.Builder
	rest := input
	for {
		start := strings.Index(rest, "{{")
		if start < 0 {
			b.WriteString(rest)
			return b.String(), true
		}
		endRel := strings.Index(rest[start+2:], "}}")
		if endRel < 0 {
			return "", false
		}
		b.WriteString(rest[:start])
		name := strings.TrimSpace(rest[start+2 : start+2+endRel])
		value, ok := vars[name]
		if !ok || strings.TrimSpace(value) == "" {
			return "", false
		}
		b.WriteString(value)
		rest = rest[start+2+endRel+2:]
	}
}

func postmanRawScheme(raw string) (string, bool) {
	idx := strings.Index(raw, "://")
	if idx <= 0 {
		return "", false
	}
	scheme := strings.ToLower(strings.TrimSpace(raw[:idx]))
	if scheme == "http" || scheme == "https" {
		return scheme, true
	}
	return "", false
}

func postmanSanitizeBaseURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if strings.ContainsAny(raw, "{} \t\r\n") {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	u.Scheme = strings.ToLower(u.Scheme)
	if u.Scheme != "http" && u.Scheme != "https" {
		return ""
	}
	u.User = nil
	u.RawQuery = ""
	u.ForceQuery = false
	u.Fragment = ""
	u.RawFragment = ""
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawPath = ""
	return strings.TrimRight(u.String(), "/")
}

func postmanSanitizedCandidate(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if idx := strings.IndexAny(raw, "?#"); idx >= 0 {
		raw = raw[:idx]
	}
	if schemeIdx := strings.Index(raw, "://"); schemeIdx >= 0 {
		rest := raw[schemeIdx+3:]
		authority := rest
		if end := strings.IndexAny(rest, "/"); end >= 0 {
			authority = rest[:end]
		}
		if at := strings.LastIndex(authority, "@"); at >= 0 {
			raw = raw[:schemeIdx+3] + rest[at+1:]
		}
	}
	return clipRunes(raw, maxPathRunes)
}

func postmanSummary(itemName string, description json.RawMessage) string {
	summary := collapseWhitespace(itemName)
	if summary == "" {
		summary = collapseWhitespace(postmanDescriptionText(description))
	}
	return clipRunes(summary, maxSummaryRunes)
}

func postmanDescriptionText(raw json.RawMessage) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return ""
	}
	if trimmed[0] == '"' {
		var value string
		if err := json.Unmarshal(trimmed, &value); err == nil {
			return value
		}
		return ""
	}
	if trimmed[0] == '{' {
		var obj struct {
			Content flexString `json:"content"`
		}
		if err := json.Unmarshal(trimmed, &obj); err == nil {
			return string(obj.Content)
		}
	}
	return ""
}

func postmanMethodRank(method string) int {
	lower := strings.ToLower(strings.TrimSpace(method))
	for i, candidate := range methodOrder {
		if candidate == lower {
			return i
		}
	}
	return len(methodOrder)
}
