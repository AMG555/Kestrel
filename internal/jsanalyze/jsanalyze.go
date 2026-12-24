// Package jsanalyze performs a deterministic, local-only static scan of a
// supplied JavaScript capture.
//
// It never executes JavaScript and never sends a network request. The scan is a
// bounded text/regex pass that extracts candidate endpoint references, query
// parameter names, source-map references and redacted secret-candidate
// indicators. It is deliberately not a JavaScript parser: results are leads,
// not proof that an endpoint exists, that a secret is valid or that a
// vulnerability is exploitable.
//
// Secret candidates never include the matched value. Reported endpoints drop
// query strings, fragments and userinfo; query parameter names are returned
// separately.
package jsanalyze

import (
	"net/url"
	pathpkg "path"
	"regexp"
	"sort"
	"strings"
)

const (
	// MaxScriptBytes is the maximum script prefix scanned by Analyze. Larger
	// inputs are truncated and reported as script_truncated.
	MaxScriptBytes = 1 << 20

	maxEndpointBytes        = 2048
	maxSourceMapBytes       = 1024
	maxEndpoints            = 300
	maxQueryParameters      = 100
	maxSourceMaps           = 50
	maxSecretCandidates     = 100
	maxRawEndpointMatches   = 5000
	maxSourceMapSummaryList = 20
	maxRawMatchesPerRule    = 200
	maxDOMXSSLeads          = 100
	maxDOMXSSVariables      = 200
	maxDOMXSSIdentifierLen  = 64
	maxDOMXSSSummaryPairs   = 50
)

// Closed endpoint-kind vocabulary.
const (
	EndpointAbsoluteURL      = "absolute_url"
	EndpointWebSocketURL     = "websocket_url"
	EndpointRootRelativePath = "root_relative_path"
)

// Closed confidence vocabulary for secret candidates.
const (
	ConfidenceHigh   = "high"
	ConfidenceMedium = "medium"
	ConfidenceLow    = "low"
)

// Input is a caller-supplied or crawler-observed JavaScript capture.
type Input struct {
	Body []byte
}

// Endpoint is one candidate URL/path reference found in the script. Value has
// query string, fragment and userinfo removed.
type Endpoint struct {
	Kind   string `json:"kind"`
	Value  string `json:"value"`
	Line   int    `json:"line"`
	Column int    `json:"column"`
}

// SourceMap is one sourceMappingURL reference. It is not fetched.
type SourceMap struct {
	Value  string `json:"value"`
	Line   int    `json:"line"`
	Column int    `json:"column"`
}

// SecretCandidate is one redacted pattern match. The matched value is never
// included; only the pattern name, confidence, location and byte length are
// reported. Key is set only for generic key/value assignment candidates.
type SecretCandidate struct {
	Pattern    string `json:"pattern"`
	Confidence string `json:"confidence"`
	Line       int    `json:"line"`
	Column     int    `json:"column"`
	Length     int    `json:"length"`
	Key        string `json:"key,omitempty"`
}

// DOMXSSLead is one static source-to-sink candidate found in the script text.
// Source and Sink are canonical names (for example "location.hash" and
// and "innerHTML"); Via names a tainted variable when the flow crosses a simple
// assignment. No source-code excerpt or matched value is included. A lead is a
// triage hint from a text pass, not proof of executable DOM XSS.
type DOMXSSLead struct {
	Source     string `json:"source"`
	Sink       string `json:"sink"`
	Confidence string `json:"confidence"`
	Line       int    `json:"line"`
	Column     int    `json:"column"`
	Via        string `json:"via,omitempty"`
}

// Result is the deterministic output of one Analyze call.
type Result struct {
	Endpoints          []Endpoint        `json:"endpoints"`
	QueryParameters    []string          `json:"query_parameters"`
	SourceMaps         []SourceMap       `json:"source_maps"`
	SecretCandidates   []SecretCandidate `json:"secret_candidates"`
	DOMXSSLeads        []DOMXSSLead      `json:"dom_xss_leads"`
	ScriptScannedBytes int               `json:"script_scanned_bytes"`
	ScriptTruncated    bool              `json:"script_truncated,omitempty"`
	Truncated          bool              `json:"truncated,omitempty"`
}

// Summary is a bounded, persistable projection of a scan result. Counts are
// per analyzed block; lists are deduplicated and bounded samples. Secret values
// and source-code excerpts are never represented.
type Summary struct {
	BlocksAnalyzed          int      `json:"blocks_analyzed"`
	EndpointCount           int      `json:"endpoint_count"`
	QueryParameterCount     int      `json:"query_parameter_count"`
	QueryParameters         []string `json:"query_parameters,omitempty"`
	SourceMapCount          int      `json:"source_map_count"`
	SourceMaps              []string `json:"source_maps,omitempty"`
	SecretCandidateCount    int      `json:"secret_candidate_count"`
	SecretCandidatePatterns []string `json:"secret_candidate_patterns,omitempty"`
	DOMXSSLeadCount         int      `json:"dom_xss_lead_count,omitempty"`
	DOMXSSPairs             []string `json:"dom_xss_pairs,omitempty"`
	Truncated               bool     `json:"truncated,omitempty"`
}

var (
	reAbsoluteEndpoint = regexp.MustCompile(`(?i)(?:https?|wss?)://[A-Za-z0-9\-._~:/?#\[\]@!$&()*+,;=%]+`)
	reQuotedRootPath   = regexp.MustCompile("[\"'`](/[A-Za-z0-9_\\-./{}$:~@!&+,;=%*?]*)[\"'`]")
	reSourceMap        = regexp.MustCompile("(?m)//[#@]\\s*sourceMappingURL=([^\\s\"'`]+)")

	reGenericSecretAssignment = regexp.MustCompile(`(?i)(?:\b|["'])([A-Za-z_][A-Za-z0-9_-]{0,48})["']?\s*[:=]\s*["']([^"'\r\n]{8,256})["']`)

	reDOMAssignment = regexp.MustCompile(`\b([A-Za-z_$][A-Za-z0-9_$]*)\s*(\+=|=)`)
	reDOMIdentifier = regexp.MustCompile(`[A-Za-z_$][A-Za-z0-9_$]*`)
)

type domSourceRule struct {
	name string
	re   *regexp.Regexp
}

type domSinkRule struct {
	name       string
	confidence string
	re         *regexp.Regexp
}

// domSourceRules are bounded, case-insensitive text matches for common
// client-side attacker-influenced data sources. Ordering is deterministic and
// only used to break offset ties.
var domSourceRules = []domSourceRule{
	{name: "document.cookie", re: regexp.MustCompile(`(?i)\bdocument\.cookie\b`)},
	{name: "document.referrer", re: regexp.MustCompile(`(?i)\bdocument\.referrer\b`)},
	{name: "document.documentURI", re: regexp.MustCompile(`(?i)\bdocument\.documenturi\b`)},
	{name: "document.URL", re: regexp.MustCompile(`(?i)\bdocument\.url\b`)},
	{name: "document.location", re: regexp.MustCompile(`(?i)\bdocument\.location\b`)},
	{name: "location.href", re: regexp.MustCompile(`(?i)\b(?:window\.)?location\.href\b`)},
	{name: "location.search", re: regexp.MustCompile(`(?i)\b(?:window\.)?location\.search\b`)},
	{name: "location.hash", re: regexp.MustCompile(`(?i)\b(?:window\.)?location\.hash\b`)},
	{name: "location.pathname", re: regexp.MustCompile(`(?i)\b(?:window\.)?location\.pathname\b`)},
	{name: "window.name", re: regexp.MustCompile(`(?i)\bwindow\.name\b`)},
	{name: "localStorage.getItem", re: regexp.MustCompile(`(?i)\blocalstorage\.getitem\s*\(`)},
	{name: "sessionStorage.getItem", re: regexp.MustCompile(`(?i)\bsessionstorage\.getitem\s*\(`)},
	{name: "history.state", re: regexp.MustCompile(`(?i)\bhistory\.state\b`)},
	{name: "event.data", re: regexp.MustCompile(`(?i)\bevent\.data\b`)},
}

// domSinkRules are bounded text matches for common client-side code-execution
// and markup sinks. Confidence is a triage hint and is downgraded when the flow
// crosses a tracked variable.
var domSinkRules = []domSinkRule{
	{name: "innerHTML", confidence: ConfidenceHigh, re: regexp.MustCompile(`(?i)\.innerhtml\s*=`)},
	{name: "outerHTML", confidence: ConfidenceHigh, re: regexp.MustCompile(`(?i)\.outerhtml\s*=`)},
	{name: "insertAdjacentHTML", confidence: ConfidenceHigh, re: regexp.MustCompile(`(?i)\.insertadjacenthtml\s*\(`)},
	{name: "document.write", confidence: ConfidenceHigh, re: regexp.MustCompile(`(?i)\bdocument\.write(?:ln)?\s*\(`)},
	{name: "eval", confidence: ConfidenceHigh, re: regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_$.])eval\s*\(`)},
	{name: "Function", confidence: ConfidenceMedium, re: regexp.MustCompile(`(?:^|[^A-Za-z0-9_$.])(?:new\s+)?Function\s*\(`)},
	{name: "setAttribute", confidence: ConfidenceMedium, re: regexp.MustCompile(`(?i)\.setattribute\s*\(\s*["'](?:on[a-z]+|srcdoc)["']\s*,`)},
	{name: "srcdoc", confidence: ConfidenceMedium, re: regexp.MustCompile(`(?i)\.srcdoc\s*=`)},
	{name: "location.assign", confidence: ConfidenceMedium, re: regexp.MustCompile(`(?i)\b(?:window\.)?location\.assign\s*\(`)},
	{name: "location.replace", confidence: ConfidenceMedium, re: regexp.MustCompile(`(?i)\b(?:window\.)?location\.replace\s*\(`)},
	{name: "window.open", confidence: ConfidenceMedium, re: regexp.MustCompile(`(?i)\bwindow\.open\s*\(`)},
	{name: "location.href", confidence: ConfidenceMedium, re: regexp.MustCompile(`(?i)\b(?:window\.)?location\.href\s*=`)},
	{name: "window.location", confidence: ConfidenceMedium, re: regexp.MustCompile(`(?i)\bwindow\.location\s*=`)},
	{name: "setTimeout", confidence: ConfidenceLow, re: regexp.MustCompile(`(?i)\bsettimeout\s*\(`)},
	{name: "setInterval", confidence: ConfidenceLow, re: regexp.MustCompile(`(?i)\bsetinterval\s*\(`)},
	{name: "src", confidence: ConfidenceLow, re: regexp.MustCompile(`(?i)\.src\s*=`)},
}

type secretPattern struct {
	name       string
	confidence string
	re         *regexp.Regexp
}

var secretPatterns = []secretPattern{
	{name: "private_key_block", confidence: ConfidenceHigh, re: regexp.MustCompile(`-{5}BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-{5}`)},
	{name: "aws_access_key_id", confidence: ConfidenceHigh, re: regexp.MustCompile(`\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b`)},
	{name: "github_token", confidence: ConfidenceHigh, re: regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b`)},
	{name: "slack_token", confidence: ConfidenceHigh, re: regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,}\b`)},
	{name: "stripe_live_secret_key", confidence: ConfidenceHigh, re: regexp.MustCompile(`\b(?:sk|rk)_live_[0-9A-Za-z]{16,}\b`)},
	{name: "google_api_key", confidence: ConfidenceHigh, re: regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)},
	{name: "jwt", confidence: ConfidenceMedium, re: regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)},
	{name: "bearer_token", confidence: ConfidenceMedium, re: regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{16,}`)},
}

var staticAssetExts = map[string]bool{
	".css": true, ".png": true, ".jpg": true, ".jpeg": true, ".gif": true,
	".svg": true, ".ico": true, ".webp": true, ".avif": true, ".bmp": true,
	".js": true, ".mjs": true, ".cjs": true, ".map": true, ".wasm": true,
	".woff": true, ".woff2": true, ".ttf": true, ".otf": true, ".eot": true,
	".mp4": true, ".webm": true, ".mp3": true, ".wav": true, ".ogg": true,
	".pdf": true, ".zip": true, ".tar": true, ".gz": true, ".7z": true,
	".rar": true, ".doc": true, ".docx": true, ".xls": true, ".xlsx": true,
	".ppt": true, ".pptx": true,
}

// Analyze scans a supplied JavaScript capture and returns deterministic
// candidate references and redacted secret indicators. It performs no network
// I/O and never executes the script.
func Analyze(in Input) Result {
	body := in.Body
	result := Result{
		Endpoints:        []Endpoint{},
		QueryParameters:  []string{},
		SourceMaps:       []SourceMap{},
		SecretCandidates: []SecretCandidate{},
		DOMXSSLeads:      []DOMXSSLead{},
	}
	if len(body) > MaxScriptBytes {
		body = body[:MaxScriptBytes]
		result.ScriptTruncated = true
	}
	result.ScriptScannedBytes = len(body)
	if len(body) == 0 {
		return result
	}
	text := string(body)
	lines := newLineIndex(text)

	extractEndpoints(text, lines, &result)
	extractSourceMaps(text, lines, &result)
	extractSecretCandidates(text, lines, &result)
	extractDOMXSSLeads(text, lines, &result)
	return result
}

func extractEndpoints(text string, lines lineIndex, result *Result) {
	seen := make(map[string]bool)
	params := make(map[string]bool)

	add := func(raw string, offset int, forceKind string) {
		kind, value, names, ok := normalizeEndpoint(raw)
		if !ok {
			return
		}
		if forceKind != "" {
			kind = forceKind
		}
		for _, name := range names {
			params[name] = true
		}
		key := kind + "\x00" + value
		if seen[key] {
			return
		}
		if len(seen) >= maxEndpoints {
			result.Truncated = true
			return
		}
		seen[key] = true
		line, col := lines.at(offset)
		result.Endpoints = append(result.Endpoints, Endpoint{Kind: kind, Value: value, Line: line, Column: col})
	}

	absMatches := reAbsoluteEndpoint.FindAllStringIndex(text, maxRawEndpointMatches)
	if len(absMatches) >= maxRawEndpointMatches {
		result.Truncated = true
	}
	for _, match := range absMatches {
		raw := trimEndpointPunctuation(text[match[0]:match[1]])
		add(raw, match[0], "")
		if len(seen) >= maxEndpoints {
			break
		}
	}

	if len(seen) < maxEndpoints {
		pathMatches := reQuotedRootPath.FindAllStringSubmatchIndex(text, maxRawEndpointMatches)
		if len(pathMatches) >= maxRawEndpointMatches {
			result.Truncated = true
		}
		for _, match := range pathMatches {
			if len(match) < 4 || match[2] < 0 {
				continue
			}
			raw := text[match[2]:match[3]]
			add(raw, match[2], "")
			if len(seen) >= maxEndpoints {
				break
			}
		}
	}

	names := make([]string, 0, len(params))
	for name := range params {
		names = append(names, name)
	}
	sort.Strings(names)
	if len(names) > maxQueryParameters {
		names = names[:maxQueryParameters]
		result.Truncated = true
	}
	result.QueryParameters = names

	sort.Slice(result.Endpoints, func(i, j int) bool {
		if result.Endpoints[i].Kind != result.Endpoints[j].Kind {
			return result.Endpoints[i].Kind < result.Endpoints[j].Kind
		}
		if result.Endpoints[i].Value != result.Endpoints[j].Value {
			return result.Endpoints[i].Value < result.Endpoints[j].Value
		}
		if result.Endpoints[i].Line != result.Endpoints[j].Line {
			return result.Endpoints[i].Line < result.Endpoints[j].Line
		}
		return result.Endpoints[i].Column < result.Endpoints[j].Column
	})
}

func normalizeEndpoint(raw string) (kind, value string, params []string, ok bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", nil, false
	}
	raw = strings.SplitN(raw, "#", 2)[0]
	query := ""
	if i := strings.IndexByte(raw, '?'); i >= 0 {
		query = raw[i+1:]
		raw = raw[:i]
	}
	params = parseQueryParameterNames(query)
	if strings.ContainsAny(raw, "\r\n\t ") || hasControl(raw) {
		return "", "", nil, false
	}

	if strings.HasPrefix(raw, "/") {
		if strings.HasPrefix(raw, "//") || raw == "/" {
			return "", "", nil, false
		}
		if hasStaticAssetExtension(raw) {
			return "", "", nil, false
		}
		if len(raw) > maxEndpointBytes {
			raw = raw[:maxEndpointBytes]
		}
		return EndpointRootRelativePath, raw, params, true
	}

	lower := strings.ToLower(raw)
	if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") &&
		!strings.HasPrefix(lower, "ws://") && !strings.HasPrefix(lower, "wss://") {
		return "", "", nil, false
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		return "", "", nil, false
	}
	scheme := strings.ToLower(parsed.Scheme)
	parsed.Scheme = scheme
	parsed.User = nil
	parsed.RawQuery = ""
	parsed.ForceQuery = false
	parsed.Fragment = ""
	parsed.RawFragment = ""
	if hasStaticAssetExtension(parsed.Path) {
		return "", "", nil, false
	}
	value = parsed.String()
	if len(value) > maxEndpointBytes {
		value = value[:maxEndpointBytes]
	}
	if scheme == "ws" || scheme == "wss" {
		return EndpointWebSocketURL, value, params, true
	}
	return EndpointAbsoluteURL, value, params, true
}

func trimEndpointPunctuation(raw string) string {
	return strings.TrimRight(raw, ".,;:!?)]}\"'")
}

func parseQueryParameterNames(query string) []string {
	if query == "" {
		return nil
	}
	seen := make(map[string]bool)
	out := make([]string, 0)
	for _, pair := range strings.Split(query, "&") {
		if pair == "" {
			continue
		}
		name := pair
		if eq := strings.IndexByte(pair, '='); eq >= 0 {
			name = pair[:eq]
		}
		if !validQueryParameterName(name) || seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, name)
		if len(out) >= maxQueryParameters {
			break
		}
	}
	return out
}

func validQueryParameterName(name string) bool {
	if name == "" || len(name) > 64 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '_' || c == '-' || c == '.' || c == '[' || c == ']':
		default:
			return false
		}
	}
	return true
}

func hasStaticAssetExtension(path string) bool {
	ext := strings.ToLower(pathpkg.Ext(path))
	return staticAssetExts[ext]
}

func hasControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func extractSourceMaps(text string, lines lineIndex, result *Result) {
	seen := make(map[string]bool)
	matches := reSourceMap.FindAllStringSubmatchIndex(text, maxRawMatchesPerRule)
	if len(matches) >= maxRawMatchesPerRule {
		result.Truncated = true
	}
	for _, match := range matches {
		if len(match) < 4 || match[2] < 0 {
			continue
		}
		raw := text[match[2]:match[3]]
		value, ok := sanitizeSourceMap(raw)
		if !ok || seen[value] {
			continue
		}
		if len(result.SourceMaps) >= maxSourceMaps {
			result.Truncated = true
			break
		}
		seen[value] = true
		line, col := lines.at(match[0])
		result.SourceMaps = append(result.SourceMaps, SourceMap{Value: value, Line: line, Column: col})
	}
	sort.Slice(result.SourceMaps, func(i, j int) bool {
		if result.SourceMaps[i].Value != result.SourceMaps[j].Value {
			return result.SourceMaps[i].Value < result.SourceMaps[j].Value
		}
		if result.SourceMaps[i].Line != result.SourceMaps[j].Line {
			return result.SourceMaps[i].Line < result.SourceMaps[j].Line
		}
		return result.SourceMaps[i].Column < result.SourceMaps[j].Column
	})
}

func sanitizeSourceMap(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.HasPrefix(strings.ToLower(raw), "data:") {
		return "", false
	}
	raw = strings.SplitN(raw, "#", 2)[0]
	if i := strings.IndexByte(raw, '?'); i >= 0 {
		raw = raw[:i]
	}
	if strings.ContainsAny(raw, "\r\n\t ") || hasControl(raw) {
		return "", false
	}
	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		parsed, err := url.Parse(raw)
		if err != nil || parsed.Host == "" {
			return "", false
		}
		parsed.User = nil
		parsed.RawQuery = ""
		parsed.Fragment = ""
		raw = parsed.String()
	} else if strings.Contains(raw, "://") || strings.HasPrefix(raw, "//") {
		return "", false
	}
	if len(raw) > maxSourceMapBytes {
		raw = raw[:maxSourceMapBytes]
	}
	return raw, true
}

type rawSecret struct {
	start      int
	end        int
	pattern    string
	confidence string
	key        string
	length     int
	generic    bool
}

type domXSSLeadKey struct {
	source, sink, via string
	line, column      int
}

func extractDOMXSSLeads(text string, lines lineIndex, result *Result) {
	tainted := make(map[string]string)
	seen := make(map[domXSSLeadKey]bool)

	start := 0
	for start <= len(text) {
		end := len(text)
		if idx := strings.IndexByte(text[start:], '\n'); idx >= 0 {
			end = start + idx
		}
		line := text[start:end]
		trimmed := strings.TrimSpace(line)
		if trimmed != "" && !strings.HasPrefix(trimmed, "//") && !strings.HasPrefix(trimmed, "*") && !strings.HasPrefix(trimmed, "/*") {
			markDOMAssignments(line, tainted, &result.Truncated)
			recordDOMSinks(line, start, lines, tainted, seen, result)
		}
		if end >= len(text) {
			break
		}
		start = end + 1
	}

	sort.SliceStable(result.DOMXSSLeads, func(i, j int) bool {
		a, b := result.DOMXSSLeads[i], result.DOMXSSLeads[j]
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.Column != b.Column {
			return a.Column < b.Column
		}
		if a.Sink != b.Sink {
			return a.Sink < b.Sink
		}
		if a.Source != b.Source {
			return a.Source < b.Source
		}
		return a.Via < b.Via
	})
}

// markDOMAssignments updates simple variable taint from one line's assignments.
func markDOMAssignments(line string, tainted map[string]string, truncated *bool) {
	for _, match := range reDOMAssignment.FindAllStringSubmatchIndex(line, maxRawMatchesPerRule) {
		if len(match) < 6 || match[2] < 0 || match[4] < 0 {
			continue
		}
		name := line[match[2]:match[3]]
		if len(name) > maxDOMXSSIdentifierLen {
			continue
		}
		op := line[match[4]:match[5]]
		opPos := match[1]
		if opPos < len(line) && (line[opPos] == '=' || line[opPos] == '>') {
			continue
		}
		if match[0] > 0 {
			prev := line[match[0]-1]
			if prev == '.' || prev == '"' || prev == '\'' || prev == '`' {
				continue
			}
		}
		// Skip relational operators that are not assignments (for example
		// "a != b" or "a <= b") as well as arrow expressions.
		if match[0] > 0 {
			prev := line[match[0]-1]
			if prev == '!' || prev == '<' || prev == '>' || prev == '=' {
				continue
			}
		}
		rhs := statementTail(line, match[1])
		if source, _, ok := findDOMSource(rhs); ok {
			if _, exists := tainted[name]; !exists && len(tainted) >= maxDOMXSSVariables {
				if truncated != nil {
					*truncated = true
				}
				continue
			}
			tainted[name] = source
			continue
		}
		if _, source, ok := findTaintedIdentifier(rhs, tainted); ok {
			if _, exists := tainted[name]; !exists && len(tainted) >= maxDOMXSSVariables {
				if truncated != nil {
					*truncated = true
				}
				continue
			}
			tainted[name] = source
			continue
		}
		if op == "=" {
			delete(tainted, name)
		}
	}
}

func recordDOMSinks(line string, lineStart int, lines lineIndex, tainted map[string]string, seen map[domXSSLeadKey]bool, result *Result) {
	for _, rule := range domSinkRules {
		for _, match := range rule.re.FindAllStringIndex(line, maxRawMatchesPerRule) {
			end := match[1]
			if end < len(line) && (line[end] == '=' || line[end] == '>') {
				continue
			}
			tail := statementTail(line, end)
			source, _, direct := findDOMSource(tail)
			via := ""
			if !direct {
				var viaName string
				var found bool
				viaName, source, found = findTaintedIdentifier(tail, tainted)
				if !found {
					continue
				}
				via = viaName
			}
			conf := rule.confidence
			if !direct {
				switch conf {
				case ConfidenceHigh:
					conf = ConfidenceMedium
				case ConfidenceMedium:
					conf = ConfidenceLow
				}
			}
			lineNo, col := lines.at(lineStart + match[0])
			key := domXSSLeadKey{source: source, sink: rule.name, via: via, line: lineNo, column: col}
			if seen[key] {
				continue
			}
			if len(result.DOMXSSLeads) >= maxDOMXSSLeads {
				result.Truncated = true
				return
			}
			seen[key] = true
			result.DOMXSSLeads = append(result.DOMXSSLeads, DOMXSSLead{
				Source:     source,
				Sink:       rule.name,
				Confidence: conf,
				Line:       lineNo,
				Column:     col,
				Via:        via,
			})
		}
	}
}

func statementTail(line string, from int) string {
	if from < 0 {
		from = 0
	}
	if from >= len(line) {
		return ""
	}
	tail := line[from:]
	if idx := strings.IndexByte(tail, ';'); idx >= 0 {
		tail = tail[:idx]
	}
	return tail
}

func findDOMSource(s string) (name string, offset int, ok bool) {
	bestOffset := -1
	bestName := ""
	for _, rule := range domSourceRules {
		loc := rule.re.FindStringIndex(s)
		if loc == nil {
			continue
		}
		if bestOffset < 0 || loc[0] < bestOffset {
			bestOffset = loc[0]
			bestName = rule.name
		}
	}
	return bestName, bestOffset, bestOffset >= 0
}

func findTaintedIdentifier(s string, tainted map[string]string) (name, source string, ok bool) {
	if len(tainted) == 0 {
		return "", "", false
	}
	for _, loc := range reDOMIdentifier.FindAllStringIndex(s, maxRawMatchesPerRule) {
		if loc[0] > 0 && s[loc[0]-1] == '.' {
			continue
		}
		if loc[1]-loc[0] > maxDOMXSSIdentifierLen {
			continue
		}
		ident := s[loc[0]:loc[1]]
		if src, found := tainted[ident]; found {
			return ident, src, true
		}
	}
	return "", "", false
}

func extractSecretCandidates(text string, lines lineIndex, result *Result) {
	specific := make([]rawSecret, 0)
	for _, rule := range secretPatterns {
		matches := rule.re.FindAllStringIndex(text, maxSecretCandidates+1)
		if len(matches) > maxSecretCandidates {
			result.Truncated = true
			matches = matches[:maxSecretCandidates]
		}
		for _, match := range matches {
			specific = append(specific, rawSecret{
				start:      match[0],
				end:        match[1],
				pattern:    rule.name,
				confidence: rule.confidence,
				length:     match[1] - match[0],
			})
		}
	}

	generics := make([]rawSecret, 0)
	genericMatches := reGenericSecretAssignment.FindAllStringSubmatchIndex(text, maxSecretCandidates+1)
	if len(genericMatches) > maxSecretCandidates {
		result.Truncated = true
		genericMatches = genericMatches[:maxSecretCandidates]
	}
	for _, match := range genericMatches {
		if len(match) < 6 || match[2] < 0 || match[4] < 0 {
			continue
		}
		key := text[match[2]:match[3]]
		value := text[match[4]:match[5]]
		if !looksLikeSecretKey(key) || isPlaceholderSecretValue(value) {
			continue
		}
		generics = append(generics, rawSecret{
			start:      match[0],
			end:        match[1],
			pattern:    "generic_secret_assignment",
			confidence: ConfidenceLow,
			key:        boundedIdentifier(key),
			length:     len(value),
			generic:    true,
		})
	}

	all := make([]rawSecret, 0, len(specific)+len(generics))
	all = append(all, specific...)
	all = append(all, generics...)
	sort.SliceStable(all, func(i, j int) bool {
		ri, rj := confidenceRank(all[i].confidence), confidenceRank(all[j].confidence)
		if ri != rj {
			return ri > rj
		}
		if all[i].generic != all[j].generic {
			return !all[i].generic
		}
		if all[i].start != all[j].start {
			return all[i].start < all[j].start
		}
		if all[i].end != all[j].end {
			return all[i].end > all[j].end
		}
		return all[i].pattern < all[j].pattern
	})

	kept := make([]rawSecret, 0, maxSecretCandidates)
	for _, cand := range all {
		overlaps := false
		for _, existing := range kept {
			if cand.start < existing.end && existing.start < cand.end {
				overlaps = true
				break
			}
		}
		if overlaps {
			continue
		}
		if len(kept) >= maxSecretCandidates {
			result.Truncated = true
			break
		}
		kept = append(kept, cand)
	}

	sort.SliceStable(kept, func(i, j int) bool {
		if kept[i].start != kept[j].start {
			return kept[i].start < kept[j].start
		}
		return kept[i].pattern < kept[j].pattern
	})
	for _, cand := range kept {
		line, col := lines.at(cand.start)
		result.SecretCandidates = append(result.SecretCandidates, SecretCandidate{
			Pattern:    cand.pattern,
			Confidence: cand.confidence,
			Line:       line,
			Column:     col,
			Length:     cand.length,
			Key:        cand.key,
		})
	}
}

func confidenceRank(confidence string) int {
	switch confidence {
	case ConfidenceHigh:
		return 3
	case ConfidenceMedium:
		return 2
	case ConfidenceLow:
		return 1
	default:
		return 0
	}
}

func looksLikeSecretKey(key string) bool {
	lower := strings.ToLower(key)
	for _, needle := range []string{
		"apikey", "api_key", "api-key", "secret", "token", "password", "passwd",
		"privatekey", "private_key", "private-key", "accesskey", "access_key",
		"access-key", "clientsecret", "client_secret", "client-secret",
		"credential", "authtoken", "auth_token", "auth-token",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

func isPlaceholderSecretValue(value string) bool {
	value = strings.TrimSpace(value)
	if len(value) < 8 || len(value) > 256 {
		return true
	}
	if strings.ContainsAny(value, " \t\r\n") {
		return true
	}
	lower := strings.ToLower(value)
	for _, needle := range []string{
		"${", "process.env", "import.meta", "undefined", "null", "example",
		"placeholder", "redacted", "changeme", "change_me", "your_", "your-",
		"dummy", "sample", "xxxx", "****", "{{", "}}", "<", ">", "://",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	if strings.HasPrefix(lower, "$") || strings.HasPrefix(value, "/") || strings.HasPrefix(value, ".") {
		return true
	}
	first := lower[0]
	allSame := true
	for i := 1; i < len(lower); i++ {
		if lower[i] != first {
			allSame = false
			break
		}
	}
	return allSame
}

func boundedIdentifier(key string) string {
	key = strings.TrimSpace(key)
	if len(key) > 64 {
		key = key[:64]
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '_' || c == '-' || c == '.':
		default:
			return ""
		}
	}
	return key
}

// Summary returns a bounded, secret-value-free projection suitable for graph
// node attributes and crawl summaries.
func (r Result) Summary() Summary {
	s := Summary{
		BlocksAnalyzed:       1,
		EndpointCount:        len(r.Endpoints),
		QueryParameterCount:  len(r.QueryParameters),
		SourceMapCount:       len(r.SourceMaps),
		SecretCandidateCount: len(r.SecretCandidates),
		DOMXSSLeadCount:      len(r.DOMXSSLeads),
		Truncated:            r.Truncated || r.ScriptTruncated,
	}
	s.QueryParameters = copyBoundedStrings(r.QueryParameters, maxQueryParameters, &s.Truncated)
	seenMaps := make(map[string]bool)
	for _, m := range r.SourceMaps {
		if len(s.SourceMaps) >= maxSourceMapSummaryList {
			break
		}
		if m.Value == "" || seenMaps[m.Value] {
			continue
		}
		seenMaps[m.Value] = true
		s.SourceMaps = append(s.SourceMaps, m.Value)
	}
	patterns := make(map[string]bool)
	for _, c := range r.SecretCandidates {
		if c.Pattern != "" {
			patterns[c.Pattern] = true
		}
	}
	s.SecretCandidatePatterns = sortedKeys(patterns)
	pairs := make(map[string]bool)
	for _, lead := range r.DOMXSSLeads {
		if lead.Source != "" && lead.Sink != "" {
			pairs[lead.Source+"->"+lead.Sink] = true
		}
	}
	s.DOMXSSPairs = boundedSortedKeys(pairs, maxDOMXSSSummaryPairs, &s.Truncated)
	return s
}

// MergeSummaries combines per-block summaries. Counts are summed; list fields
// are deduplicated and bounded.
func MergeSummaries(summaries ...Summary) Summary {
	out := Summary{}
	params := make(map[string]bool)
	maps := make(map[string]bool)
	patterns := make(map[string]bool)
	pairs := make(map[string]bool)
	for _, s := range summaries {
		out.BlocksAnalyzed += s.BlocksAnalyzed
		out.EndpointCount += s.EndpointCount
		out.QueryParameterCount += s.QueryParameterCount
		out.SourceMapCount += s.SourceMapCount
		out.SecretCandidateCount += s.SecretCandidateCount
		out.DOMXSSLeadCount += s.DOMXSSLeadCount
		out.Truncated = out.Truncated || s.Truncated
		for _, p := range s.QueryParameters {
			params[p] = true
		}
		for _, m := range s.SourceMaps {
			maps[m] = true
		}
		for _, p := range s.SecretCandidatePatterns {
			patterns[p] = true
		}
		for _, p := range s.DOMXSSPairs {
			pairs[p] = true
		}
	}
	if out.BlocksAnalyzed == 0 && len(summaries) == 0 {
		return out
	}
	out.QueryParameters = boundedSortedKeys(params, maxQueryParameters, &out.Truncated)
	out.SourceMaps = boundedSortedKeys(maps, maxSourceMapSummaryList, &out.Truncated)
	out.SecretCandidatePatterns = sortedKeys(patterns)
	out.DOMXSSPairs = boundedSortedKeys(pairs, maxDOMXSSSummaryPairs, &out.Truncated)
	return out
}

func copyBoundedStrings(in []string, limit int, truncated *bool) []string {
	if len(in) == 0 {
		return nil
	}
	if len(in) > limit {
		in = in[:limit]
		if truncated != nil {
			*truncated = true
		}
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func sortedKeys(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func boundedSortedKeys(m map[string]bool, limit int, truncated *bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := sortedKeys(m)
	if len(out) > limit {
		out = out[:limit]
		if truncated != nil {
			*truncated = true
		}
	}
	return out
}

type lineIndex []int

func newLineIndex(s string) lineIndex {
	starts := make([]int, 1, 1+strings.Count(s, "\n"))
	starts[0] = 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			starts = append(starts, i+1)
		}
	}
	return lineIndex(starts)
}

func (li lineIndex) at(offset int) (line, column int) {
	if len(li) == 0 {
		return 1, 1
	}
	if offset < 0 {
		offset = 0
	}
	idx := sort.Search(len(li), func(i int) bool { return li[i] > offset }) - 1
	if idx < 0 {
		idx = 0
	}
	return idx + 1, offset - li[idx] + 1
}
