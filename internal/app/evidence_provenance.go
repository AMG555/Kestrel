package app

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"kestrel/internal/database"
)

// minProvenanceFragment is the shortest evidence line worth checking. Below
// this, a line is usually a status word or a bare URL that any tool call for
// the target would satisfy, so matching it proves nothing.
const minProvenanceFragment = 24

// ansiEscape strips terminal color sequences from tool output, which some
// scanners emit and which would otherwise never match a clean evidence line.
var ansiEscape = regexp.MustCompile(`\x1b\[[0-9;]*[A-Za-z]`)

// httpStatusLine finds the status a quoted response reported, whether it was
// written as an HTTP start line, as prose ("HTTP 302 redirect") or as a bare
// "status: 403".
var httpStatusLine = regexp.MustCompile(`(?i)(?:HTTP(?:/\d(?:\.\d)?)?\s+|status(?:[ _]code)?["']?\s*[:=]\s*["']?)([1-5]\d\d)\b`)

var (
	evidenceRequestLine  = regexp.MustCompile(`(?i)^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE|CONNECT)\s+\S+`)
	evidenceStatusLine   = regexp.MustCompile(`(?i)\bHTTP/\d(?:\.\d)?\s+[1-5]\d\d\b`)
	evidenceHeaderLine   = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9-]{1,40}):\s*(.+)$`)
	headerValueIsAbsence = regexp.MustCompile(`(?i)(not present|absent|missing|none|removed|disabled|false|omitted|unset|\bno\s+(?:header|value|protection|policy)\b)`)
)

// evidenceProvenance reports whether a recorded finding's evidence can be tied
// to output the agent actually received.
type evidenceProvenance struct {
	// Checked is false when the conversation has no tool executions to check
	// against (for example a finding recorded by hand through the API). A
	// record without tool output is allowed but cannot be called observed.
	Checked bool
	// Matched reports that at least one distinctive evidence line appears in a
	// tool execution from this conversation.
	Matched bool
	// ExecutionID names the execution the evidence matched, for the audit log.
	ExecutionID string
	// MatchedLine is the evidence line that matched, for diagnostics.
	MatchedLine string
	// SourceTool, SourceOutput and SourceLine describe the recorded execution
	// that satisfied the check: the tool that ran, the output it produced and
	// the raw output line that matched. They are what the receipt artifact is
	// built from, so the finding keeps the bytes rather than only a claim that
	// some bytes once matched.
	SourceTool   string
	SourceOutput string
	SourceLine   string
	// Reason explains a rejected record in terms the agent can act on.
	Reason string
}

// verifyEvidenceProvenance checks that a finding's evidence quotes bytes that
// appear in a tool execution from the same conversation. An autonomous agent
// has no other legitimate source for a header, status line or response body, so
// a claim that matches nothing is treated as unobserved and refused rather than
// stored as a real finding.
//
// The check is deliberately forgiving about structure and strict about
// content: evidence may add prose, numbering and formatting, but at least one
// distinctive line must appear verbatim (case- and whitespace-insensitive) in
// the recorded tool arguments, result, error or partial output.
func verifyEvidenceProvenance(db *database.DB, conversationID, target, evidence string) evidenceProvenance {
	evidence = strings.TrimSpace(evidence)
	if db == nil || strings.TrimSpace(conversationID) == "" || evidence == "" {
		return evidenceProvenance{}
	}

	executions, err := db.LoadRecentToolExecutionsForConversation(conversationID, 200)
	if err != nil || len(executions) == 0 {
		return evidenceProvenance{}
	}

	type source struct {
		id      string
		tool    string
		target  string
		paths   []string
		output  string
		raw     string
		decoded []string
	}
	sources := make([]source, 0, len(executions))
	for _, exec := range executions {
		if exec == nil {
			continue
		}
		var all, output strings.Builder
		all.WriteString(exec.ToolName)
		all.WriteString("\n")
		all.WriteString(exec.Status)
		all.WriteString("\n")
		if len(exec.Arguments) > 0 {
			if raw, err := json.Marshal(exec.Arguments); err == nil {
				all.WriteString(string(raw))
				all.WriteString("\n")
				if decoded, derr := url.QueryUnescape(string(raw)); derr == nil {
					all.WriteString(decoded)
					all.WriteString("\n")
				}
			}
		}
		if exec.Result != nil {
			for _, content := range exec.Result.Content {
				output.WriteString(content.Text)
				output.WriteString("\n")
			}
		}
		if exec.Error != "" {
			output.WriteString(exec.Error)
			output.WriteString("\n")
		}
		if exec.PartialOutput != "" {
			output.WriteString(exec.PartialOutput)
			output.WriteString("\n")
		}
		all.WriteString(output.String())
		rawOutput := strings.TrimSuffix(output.String(), "\n")
		requestPaths := executionRequestPaths(exec.Arguments)
		// Some tools print a compressed HTTP body (gzip, zlib/deflate or raw
		// deflate). Decode bounded, text-like variants and match evidence against
		// both the bytes the tool printed and the decoded body, so a real quote
		// from a compressed response is not rejected as fabricated. The raw
		// output is still kept for the receipt, falling back to the decoded text
		// when the match exists only after decoding.
		decoded := decodeCompressedEvidence(rawOutput)
		var haystack strings.Builder
		haystack.WriteString(output.String())
		for _, d := range decoded {
			haystack.WriteString("\n")
			haystack.WriteString(d)
		}
		sources = append(sources, source{
			id:      exec.ID,
			tool:    exec.ToolName,
			target:  normalizeEvidence(all.String()),
			paths:   requestPaths,
			output:  normalizeEvidence(haystack.String()),
			raw:     rawOutput,
			decoded: decoded,
		})
	}

	// A finding whose target never appears in a tool call is a claim about a
	// host this session never touched; reject it even if some line matches.
	if host := targetHost(target); host != "" {
		touched := false
		for _, h := range sources {
			if strings.Contains(h.target, host) {
				touched = true
				break
			}
		}
		if !touched {
			return evidenceProvenance{
				Checked: true,
				Reason:  "evidence provenance check failed: this conversation has no tool call for target " + host + ". Run the request first, then record what you observed.",
			}
		}
	}

	// Restrict matching to executions whose request target is related to the
	// finding target. A host-touch check alone lets an unrelated response from
	// the same host satisfy a claim about a different endpoint: a generic line
	// such as a Content-Type header appears in many JSON responses, so matching
	// the newest response on the host could bind the wrong receipt. Path-level
	// relevance picks the endpoint the finding actually names.
	targetPath := extractTargetPath(target)
	relevant := make([]source, 0, len(sources))
	for _, h := range sources {
		if targetPath != "" && targetPath != "/" && requestPathMatchStrength(h.paths, targetPath) == matchNone {
			continue
		}
		relevant = append(relevant, h)
	}
	if targetPath != "" && targetPath != "/" && len(relevant) == 0 {
		return evidenceProvenance{
			Checked: true,
			Reason: "evidence provenance check failed: this conversation has no tool call for target path " + targetPath + ". " +
				"Request that path first, then record what you observed.",
		}
	}
	if len(relevant) == 0 {
		relevant = sources
	}

	// A quoted response header is a concrete claim that the server sent that
	// header line. Requiring only one matching line anywhere in the evidence
	// lets a fabricated header ride along with a genuine content-type or URL
	// line (for example quoting x-frame-options: ALLOWALL for a response that
	// never carried the header). Validate header claims against the recorded
	// tool output first; absence statements ("X-Frame-Options: not present")
	// and request-block headers are not claims about response bytes.
	if header, bad := firstUnobservedResponseHeader(evidence, func(candidate string) bool {
		for _, h := range relevant {
			if strings.Contains(h.output, candidate) {
				return true
			}
		}
		return false
	}); bad {
		return evidenceProvenance{
			Checked: true,
			Reason: "evidence provenance check failed: quoted response header is not present in this conversation's tool output: " + truncateRunes(header, 160) + ". " +
				"Do not write headers you did not observe; quote the header line exactly as the tool printed it, or describe an absent header without inventing a value.",
		}
	}

	normTarget := normalizeEvidence(target)
	// Pick the strongest match across all relevant executions instead of
	// returning on the first line/source pair. Among same-target captures, a
	// distinctive response body beats a generic header line, and an exact
	// endpoint match beats a prefix one. Ties keep the most recent execution
	// (sources are loaded newest first) so the choice is deterministic.
	var best *evidenceProvenance
	bestScore := -1
	for _, line := range evidenceLines(evidence) {
		normalized := normalizeEvidence(line)
		if len(normalized) < minProvenanceFragment {
			continue
		}
		// A line that is only the target URL adds nothing: every call for that
		// target contains it.
		if normalized == normTarget || strings.HasPrefix(normalized, "http") && len(strings.Fields(normalized)) == 1 {
			continue
		}
		candidates := []string{normalized}
		for _, token := range strings.Fields(normalized) {
			if len(token) >= minProvenanceFragment {
				candidates = append(candidates, token)
			}
		}
		// Evidence must come from output the tool returned, not merely from a
		// request the agent sent: a URL or payload in the arguments proves the
		// call happened, not that the response contained what the finding says.
		for _, candidate := range candidates {
			if isTargetLocatorCandidate(candidate, normTarget) {
				continue
			}
			for _, h := range relevant {
				if !strings.Contains(h.output, candidate) {
					continue
				}
				score := len([]rune(candidate))
				if !isGenericObservedLine(candidate) {
					score += 1000
				}
				if targetPath != "" && targetPath != "/" {
					switch requestPathMatchStrength(h.paths, targetPath) {
					case matchExact:
						score += 500
					case matchPath:
						score += 200
					}
				}
				if score <= bestScore {
					continue
				}
				sourceOutput := h.raw
				sourceLine := rawLineContaining(h.raw, candidate)
				if sourceLine == "" {
					for _, d := range h.decoded {
						if decodedLine := rawLineContaining(d, candidate); decodedLine != "" {
							sourceOutput = d
							sourceLine = decodedLine
							break
						}
					}
				}
				if sourceLine == "" {
					sourceLine = strings.TrimSpace(line)
				}
				bestScore = score
				best = &evidenceProvenance{
					Checked:      true,
					Matched:      true,
					ExecutionID:  h.id,
					MatchedLine:  strings.TrimSpace(line),
					SourceTool:   h.tool,
					SourceOutput: sourceOutput,
					SourceLine:   sourceLine,
				}
			}
		}
	}
	if best != nil {
		return *best
	}

	return evidenceProvenance{
		Checked: true,
		Reason: "evidence provenance check failed: none of the quoted evidence appears in this conversation's tool output. " +
			"Do not write headers, cookies, status lines or response bodies you did not observe. " +
			"Re-run the exact request now and paste a line from the actual tool output (a response header, status line, body fragment or command output), then record again.",
	}
}

// rawLineContaining recovers the output line that matched, as the tool printed
// it. The gate matches normalized text, but a receipt must quote the bytes the
// tool actually returned, not the agent's paraphrase, so the raw line is looked
// up in the original output.
func rawLineContaining(raw, normalized string) string {
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		if strings.Contains(normalizeEvidence(line), normalized) {
			return strings.TrimSpace(line)
		}
	}
	return ""
}

// isTargetLocatorCandidate reports whether a candidate is only a reference to
// the target host/path rather than response content. A prose line such as
// "From earlier request to /clickjacking/x:" contains a long path token that
// appears in every tool call for that target; counting it as proof of the
// quoted response lets fabricated bytes slip through.
func isTargetLocatorCandidate(candidate, normTarget string) bool {
	if normTarget == "" {
		return false
	}
	c := strings.Trim(candidate, ".,;:!?()[]{}<>\"'")
	if c == "" {
		return true
	}
	if c != candidate && c != strings.TrimSpace(candidate) {
		candidate = c
	}
	if !(strings.HasPrefix(candidate, "http://") || strings.HasPrefix(candidate, "https://") || strings.HasPrefix(candidate, "/")) {
		return false
	}
	c = strings.Trim(c, ".,;:!?()[]{}<>\"'")
	return strings.Contains(normTarget, c) || strings.Contains(c, normTarget)
}

// firstUnobservedResponseHeader scans quoted evidence for response-header
// claims and returns the first one whose header line does not appear in the
// observed tool output. Request headers (lines following a request line until
// a blank separator), absence statements and generic prose are ignored.
func firstUnobservedResponseHeader(evidence string, observed func(string) bool) (string, bool) {
	inRequest, inResponse := false, false
	for _, raw := range strings.Split(strings.ReplaceAll(evidence, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			inRequest, inResponse = false, false
			continue
		}
		cleaned := stripEvidenceListMarker(line)
		if evidenceRequestLine.MatchString(cleaned) {
			inRequest, inResponse = true, false
			continue
		}
		if evidenceStatusLine.MatchString(cleaned) {
			inRequest, inResponse = false, true
			continue
		}
		match := evidenceHeaderLine.FindStringSubmatch(cleaned)
		if match == nil {
			if inResponse {
				inResponse = false
			}
			continue
		}
		if inRequest {
			continue
		}
		name := strings.ToLower(match[1])
		value := strings.TrimSpace(match[2])
		if headerValueIsAbsence.MatchString(value) {
			continue
		}
		if name == "http" || name == "https" || name == "data" || name == "javascript" || name == "file" || name == "ftp" {
			continue
		}
		// Require a plausible header name even inside a response block. Body
		// or error lines with a colon (for example
		// "Error: SQLITE_ERROR: near ...") are not response headers.
		if !looksLikeResponseHeaderName(name) {
			continue
		}
		if !inResponse && name == "host" {
			continue
		}
		variants := []string{normalizeEvidence(cleaned)}
		if idx := strings.Index(value, " ("); idx > 0 {
			variants = append(variants, normalizeEvidence(name+": "+strings.TrimSpace(value[:idx])))
		}
		matched := false
		for _, variant := range variants {
			if len(variant) >= 4 && observed(variant) {
				matched = true
				break
			}
		}
		if !matched {
			return cleaned, true
		}
	}
	return "", false
}

// looksLikeResponseHeaderName separates real header names from prose lines
// that happen to contain a colon ("data: URIs: ...", "Note: ...").
func looksLikeResponseHeaderName(name string) bool {
	if strings.Contains(name, "-") {
		return true
	}
	switch name {
	case "server", "date", "location", "expires", "etag", "via", "vary", "allow", "age",
		"connection", "pragma", "trailer", "upgrade", "warning", "refresh":
		return true
	}
	return false
}

// stripEvidenceListMarker removes a leading bullet or "1. " list marker.
func stripEvidenceListMarker(line string) string {
	line = strings.TrimSpace(line)
	line = strings.TrimLeft(line, "-*•> ")
	line = strings.TrimSpace(line)
	if i := strings.IndexAny(line, ".)"); i > 0 && i <= 3 {
		prefix := line[:i]
		if strings.Trim(prefix, "0123456789") == "" {
			line = strings.TrimSpace(line[i+1:])
		}
	}
	return line
}

// evidenceLines splits evidence into candidate fragments, removing list
// markers so "3. server: ..." still matches the raw line.
func evidenceLines(evidence string) []string {
	raw := strings.Split(strings.ReplaceAll(evidence, "\r\n", "\n"), "\n")
	lines := make([]string, 0, len(raw))
	for _, line := range raw {
		if line = stripEvidenceListMarker(line); line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

// normalizeEvidence lowercases, strips ANSI colors and collapses whitespace so
// formatting differences do not defeat a real match.
func normalizeEvidence(s string) string {
	s = ansiEscape.ReplaceAllString(s, "")
	s = strings.ToLower(s)
	return strings.Join(strings.Fields(s), " ")
}

// targetHost extracts a comparable host from a URL or bare host. A
// method-prefixed target such as "GET /api/Feedbacks" or a bare relative path
// carries no host, so it returns "empty" and the provenance gate skips the
// host-touch check (the evidence lines still have to match recorded output).
func targetHost(target string) string {
	target = strings.TrimSpace(target)
	if target == "" {
		return ""
	}
	if i := strings.IndexByte(target, ' '); i > 0 && isHTTPMethodToken(target[:i]) {
		target = strings.TrimSpace(target[i+1:])
	}
	if target == "" || strings.HasPrefix(target, "/") {
		return ""
	}
	if strings.Contains(target, "://") {
		if u, err := url.Parse(target); err == nil && u.Host != "" {
			return strings.ToLower(u.Host)
		}
	}
	fields := strings.Fields(target)
	if len(fields) == 0 {
		return ""
	}
	host := fields[0]
	if strings.HasPrefix(host, "/") {
		return ""
	}
	if i := strings.IndexAny(host, "/?#"); i > 0 {
		host = host[:i]
	} else if i == 0 {
		return ""
	}
	return strings.ToLower(host)
}

func isHTTPMethodToken(token string) bool {
	switch strings.ToUpper(strings.TrimSpace(token)) {
	case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE", "CONNECT":
		return true
	default:
		return false
	}
}

// provenance source matching levels.
const (
	matchNone = iota
	matchPath
	matchExact
)

var executionTargetKeys = map[string]bool{
	"url": true, "uri": true, "path": true, "paths": true, "endpoint": true,
	"endpoints": true, "target": true, "targets": true, "target_url": true,
	"base_url": true, "baseurl": true, "start_url": true, "seed": true,
	"seeds": true, "urls": true,
}

// executionHeaderKeys are argument keys that carry request headers. Values
// under these keys are only inspected for explicit path-override headers below;
// authorization cookies and other header values are never treated as target
// paths.
var executionHeaderKeys = map[string]bool{
	"header": true, "headers": true, "request_header": true, "request_headers": true,
}

// executionPathOverrideHeaders are request headers that reverse proxies route
// on while the tool argument URL still names the front-door path. A finding for
// the routed path is backed by that execution only when the header explicitly
// names the path; arbitrary headers cannot make an unrelated response relevant.
var executionPathOverrideHeaders = map[string]bool{
	"x-original-url":   true,
	"x-rewrite-url":    true,
	"x-original-path":  true,
	"x-original-uri":   true,
	"x-forwarded-path": true,
	"x-forwarded-uri":  true,
}

// executionRequestPaths extracts normalized request paths from a tool call's
// structured target arguments. It only inspects explicit target keys and path
// override headers so a SQLi payload, authorization value or body field that
// happens to contain a URL cannot make an unrelated execution look relevant.
func executionRequestPaths(args map[string]interface{}) []string {
	if len(args) == 0 {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	var add func(v interface{})
	add = func(v interface{}) {
		switch t := v.(type) {
		case string:
			if p := extractTargetPath(t); p != "" && !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		case []interface{}:
			for _, item := range t {
				add(item)
			}
		case map[string]interface{}:
			for _, item := range t {
				add(item)
			}
		}
	}
	var addOverrideHeaderPaths func(v interface{})
	addOverrideHeaderPaths = func(v interface{}) {
		switch t := v.(type) {
		case map[string]interface{}:
			keys := make([]string, 0, len(t))
			for k := range t {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				if executionPathOverrideHeaders[strings.ToLower(strings.TrimSpace(k))] {
					add(t[k])
				}
			}
		case []interface{}:
			for _, item := range t {
				addOverrideHeaderPaths(item)
			}
		}
	}
	var walk func(v interface{})
	walk = func(v interface{}) {
		switch t := v.(type) {
		case map[string]interface{}:
			keys := make([]string, 0, len(t))
			for k := range t {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				lk := strings.ToLower(strings.TrimSpace(k))
				switch {
				case executionTargetKeys[lk]:
					add(t[k])
				case executionHeaderKeys[lk]:
					addOverrideHeaderPaths(t[k])
				default:
					walk(t[k])
				}
			}
		case []interface{}:
			for _, item := range t {
				walk(item)
			}
		}
	}
	walk(args)
	return out
}

// extractTargetPath returns a normalized URL path for a finding target or
// tool argument. Method prefixes, scheme/host, query and fragment are
// removed; bare hosts and empty targets yield "".
func extractTargetPath(target string) string {
	target = strings.TrimSpace(target)
	if target == "" {
		return ""
	}
	if i := strings.IndexAny(target, " \t\r\n"); i > 0 && isHTTPMethodToken(target[:i]) {
		target = strings.TrimSpace(target[i+1:])
	}
	if target == "" {
		return ""
	}
	// Targets sometimes carry trailing prose ("GET /catalog - searchTerm
	// parameter"); only the first path/URL token identifies the endpoint.
	if fields := strings.Fields(target); len(fields) > 1 && (strings.HasPrefix(target, "/") || strings.Contains(fields[0], "://")) {
		target = fields[0]
	}
	if strings.Contains(target, "://") {
		u, err := url.Parse(target)
		if err != nil || u.Host == "" {
			return ""
		}
		p := u.EscapedPath()
		if decoded, derr := url.PathUnescape(p); derr == nil {
			p = decoded
		}
		return normalizeTargetPath(p)
	}
	if strings.HasPrefix(target, "/") {
		p := target
		if i := strings.IndexAny(p, "?#"); i >= 0 {
			p = p[:i]
		}
		if decoded, err := url.PathUnescape(p); err == nil {
			p = decoded
		}
		return normalizeTargetPath(p)
	}
	// Method-prefixed target followed by prose: use the first token.
	if fields := strings.Fields(target); len(fields) > 0 {
		first := fields[0]
		if strings.HasPrefix(first, "/") {
			return extractTargetPath(first)
		}
	}
	return ""
}

func normalizeTargetPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	for len(p) > 1 && strings.HasSuffix(p, "/") {
		p = strings.TrimSuffix(p, "/")
	}
	return p
}

// pathMatchesTarget reports whether a request path relates to a target path.
// A root target matches any path on the host (site-wide findings), a path
// segment prefix relates an endpoint to its subroutes (existing console tests
// observe /console/css/... for a /console/ finding), and {placeholder}
// segments match one concrete segment.
func pathMatchesTarget(requestPath, targetPath string) int {
	if targetPath == "" {
		return matchPath
	}
	if requestPath == "" {
		return matchNone
	}
	req := normalizeTargetPath(requestPath)
	tgt := normalizeTargetPath(targetPath)
	if req == tgt {
		return matchExact
	}
	if tgt == "/" {
		return matchPath
	}
	tsegs := strings.Split(strings.TrimPrefix(tgt, "/"), "/")
	rsegs := strings.Split(strings.TrimPrefix(req, "/"), "/")
	if len(rsegs) < len(tsegs) {
		return matchNone
	}
	for i, ts := range tsegs {
		if strings.HasPrefix(ts, "{") && strings.HasSuffix(ts, "}") {
			if rsegs[i] == "" {
				return matchNone
			}
			continue
		}
		if ts != rsegs[i] {
			return matchNone
		}
	}
	return matchPath
}

func requestPathMatchStrength(paths []string, targetPath string) int {
	best := matchNone
	for _, p := range paths {
		if m := pathMatchesTarget(p, targetPath); m > best {
			best = m
		}
	}
	return best
}

// genericObservedHeaders are response boilerplate lines that appear on many
// unrelated endpoints. They can still satisfy provenance inside a single
// relevant target, but a distinctive body line or a more specific execution
// wins when the gate chooses which receipt to bind.
var genericObservedHeaders = map[string]bool{
	"content-type": true, "server": true, "date": true, "connection": true,
	"keep-alive": true, "transfer-encoding": true, "vary": true,
	"content-length": true, "etag": true, "cache-control": true,
}

func isGenericObservedLine(candidate string) bool {
	c := strings.TrimSpace(candidate)
	if c == "" {
		return true
	}
	if evidenceStatusLine.MatchString(c) || strings.HasPrefix(c, "http/1.") || strings.HasPrefix(c, "http/2") {
		return true
	}
	if m := evidenceHeaderLine.FindStringSubmatch(c); m != nil {
		if genericObservedHeaders[strings.ToLower(m[1])] {
			return true
		}
	}
	return false
}

// impactIsOnlyRejection reports whether a critical finding's impact evidence
// quotes HTTP status lines and every one of them is a refusal. A token whose
// signature validates but which the server answers with 403 is a good finding,
// but the response the agent is citing proves the guard worked, not that the
// guard was bypassed; the same is true of a 401. Text with no status line at
// all (command output, a browser snapshot, extracted data) is left alone.
func impactIsOnlyRejection(impact string) bool {
	statuses := httpStatusLine.FindAllStringSubmatch(impact, -1)
	if len(statuses) == 0 {
		return false
	}
	for _, match := range statuses {
		if match[1][0] != '4' && match[1][0] != '5' {
			return false
		}
	}
	return true
}

// impactIsOnlyRedirect reports whether a critical finding's impact evidence
// quotes HTTP status lines and every one of them is a redirect. A 302 to a
// protected page shows where the server points a client, not what the page
// returned to an unauthenticated client; quoting only the redirect as proof of
// impact (for example an authentication bypass that never loaded the console)
// overstates what was demonstrated. Evidence with a 2xx line, or no status line
// at all (command output, extracted data), is left to the normal gates.
func impactIsOnlyRedirect(impact string) bool {
	statuses := httpStatusLine.FindAllStringSubmatch(impact, -1)
	if len(statuses) == 0 {
		return false
	}
	for _, match := range statuses {
		if match[1][0] != '3' {
			return false
		}
	}
	return true
}

// Bounds for decoding compressed tool output before the provenance check.
// Decoding is bounded in both input and output so a compressed body cannot
// turn a small tool result into a memory or CPU bomb.
const (
	maxCompressedEvidenceScan = 512 * 1024
	maxDecodedEvidenceBytes   = 1024 * 1024
)

// decodeCompressedEvidence finds bounded gzip, zlib-wrapped deflate and raw
// deflate streams in tool output and returns decoded variants that look like
// text. It never fails the provenance check: an unreadable or binary stream
// simply yields no variant and matching falls back to the raw output.
//
// Tool results reach the agent as JSON text, so a binary compressed body is
// usually printed as base64 or as a byte-escape string (\x1f\x8b...). Both
// forms, as well as raw bytes in an in-memory result, are considered as stream
// containers.
func decodeCompressedEvidence(raw string) []string {
	if raw == "" {
		return nil
	}
	out := make([]string, 0, 4)
	seen := make(map[string]bool)
	add := func(decoded []byte) {
		if len(out) >= 8 || len(decoded) == 0 || len(decoded) > maxDecodedEvidenceBytes {
			return
		}
		if !looksLikeText(decoded) {
			return
		}
		s := string(decoded)
		if seen[s] {
			return
		}
		seen[s] = true
		out = append(out, s)
	}
	for _, data := range compressedStreamCandidates(raw) {
		decodeCompressedStreams(data, add, &out)
		if len(out) >= 8 {
			break
		}
	}
	return out
}

// compressedStreamCandidates returns bounded byte views of tool output: the
// raw text, a decoded byte-escape form when present and decoded base64 blobs.
func compressedStreamCandidates(raw string) [][]byte {
	candidates := make([][]byte, 0, 4)
	add := func(b []byte) {
		if len(b) == 0 || len(b) > maxCompressedEvidenceScan {
			return
		}
		for _, existing := range candidates {
			if bytes.Equal(existing, b) {
				return
			}
		}
		if len(candidates) < 32 {
			candidates = append(candidates, b)
		}
	}

	scanText := raw
	if len(scanText) > maxCompressedEvidenceScan*2 {
		scanText = scanText[:maxCompressedEvidenceScan*2]
	}
	rawBytes := []byte(scanText)
	if len(rawBytes) > maxCompressedEvidenceScan {
		rawBytes = rawBytes[:maxCompressedEvidenceScan]
	}
	add(rawBytes)

	if strings.Contains(scanText, `\x`) {
		if unescaped, ok := decodeHexEscapedBytes(scanText); ok {
			add(unescaped)
		}
	}

	// Base64 tokens are common for binary HTTP bodies captured by tools.
	tokens := base64BlobToken.FindAllString(scanText, 24)
	for _, tok := range tokens {
		if len(tok) > maxCompressedEvidenceScan*2 {
			tok = tok[:maxCompressedEvidenceScan*2]
		}
		for _, enc := range []*base64.Encoding{
			base64.StdEncoding, base64.RawStdEncoding,
			base64.URLEncoding, base64.RawURLEncoding,
		} {
			decoded, err := enc.DecodeString(tok)
			if err != nil || len(decoded) == 0 {
				continue
			}
			add(decoded)
			break
		}
	}
	return candidates
}

var (
	base64BlobToken = regexp.MustCompile(`[A-Za-z0-9+/_-]{16,}={0,2}`)
	hexByteEscape   = regexp.MustCompile(`\\x([0-9a-fA-F]{2})`)
)

// decodeHexEscapedBytes turns a printable byte-escape representation such as
// "\x1f\x8b\x08..." into raw bytes. Other text is preserved.
func decodeHexEscapedBytes(s string) ([]byte, bool) {
	if len(s) > maxCompressedEvidenceScan*4 {
		s = s[:maxCompressedEvidenceScan*4]
	}
	matches := hexByteEscape.FindAllStringIndex(s, -1)
	if len(matches) < 4 {
		return nil, false
	}
	out := make([]byte, 0, len(s))
	last := 0
	for _, m := range matches {
		if len(out)+m[0]-last > maxCompressedEvidenceScan {
			return nil, false
		}
		out = append(out, s[last:m[0]]...)
		hi := hexNibble(s[m[0]+2])
		lo := hexNibble(s[m[0]+3])
		if hi < 0 || lo < 0 {
			return nil, false
		}
		out = append(out, byte(hi<<4|lo))
		last = m[1]
	}
	if len(out)+len(s)-last > maxCompressedEvidenceScan {
		return nil, false
	}
	out = append(out, s[last:]...)
	return out, true
}

func hexNibble(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	default:
		return -1
	}
}

func decodeCompressedStreams(data []byte, add func([]byte), out *[]string) {
	// Gzip streams carry a fixed magic header, so they can be located even
	// when they are printed after HTTP framing or a tool prefix.
	gzipMagic := []byte{0x1f, 0x8b}
	for searchFrom, found := 0, 0; searchFrom < len(data) && found < 8 && len(*out) < 8; {
		idx := bytes.Index(data[searchFrom:], gzipMagic)
		if idx < 0 {
			break
		}
		idx += searchFrom
		if decoded, ok := tryDecodeGzip(data[idx:]); ok {
			add(decoded)
			found++
		}
		searchFrom = idx + 2
	}

	// Zlib/deflate streams have a two-byte header whose check bits identify
	// a probable start; probe bounded candidates. A raw deflate stream has no
	// header, so also try it at the stream start when nothing else decoded.
	candidates := 0
	for i := 0; i+1 < len(data) && candidates < 16 && len(*out) < 8; i++ {
		cmf, flg := data[i], data[i+1]
		if cmf&0x0f != 8 || (int(cmf)<<8|int(flg))%31 != 0 || flg&0x20 != 0 {
			continue
		}
		candidates++
		if decoded, ok := tryDecodeZlib(data[i:]); ok {
			add(decoded)
			continue
		}
		if decoded, ok := tryDecodeDeflate(data[i:]); ok {
			add(decoded)
		}
	}
	if len(*out) == 0 {
		if decoded, ok := tryDecodeDeflate(data); ok {
			add(decoded)
		}
	}
}

func tryDecodeGzip(data []byte) ([]byte, bool) {
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, false
	}
	defer zr.Close()
	return readBoundedDecoded(zr)
}

func tryDecodeZlib(data []byte) ([]byte, bool) {
	zr, err := zlib.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, false
	}
	defer zr.Close()
	return readBoundedDecoded(zr)
}

func tryDecodeDeflate(data []byte) ([]byte, bool) {
	fr := flate.NewReader(bytes.NewReader(data))
	defer fr.Close()
	return readBoundedDecoded(fr)
}

func readBoundedDecoded(r io.Reader) ([]byte, bool) {
	decoded, err := io.ReadAll(io.LimitReader(r, maxDecodedEvidenceBytes+1))
	if len(decoded) == 0 || len(decoded) > maxDecodedEvidenceBytes {
		return nil, false
	}
	// A truncated stream that still yielded text can happen when a tool clips
	// output; allow it only when no error or the text is substantial.
	if err != nil && len(decoded) < 16 {
		return nil, false
	}
	return decoded, true
}

// looksLikeText accepts valid UTF-8 with negligible control characters and at
// least one printable character, so binary noise that happens to inflate is
// not treated as response text.
func looksLikeText(data []byte) bool {
	if !utf8.Valid(data) {
		return false
	}
	printable := 0
	badControl := 0
	for _, r := range string(data) {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			continue
		case r < 0x20 || r == 0x7f:
			badControl++
		case r > 0x20:
			printable++
		}
	}
	if printable == 0 {
		return false
	}
	return badControl*100 <= len(data)
}
