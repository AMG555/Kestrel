package app

import (
	"net/url"
	pathpkg "path"
	"regexp"
	"strings"

	"kestrel/internal/database"
	"kestrel/internal/mcp"
)

// A path traversal claim is only meaningful when the traversal reaches a
// resource that cannot be fetched directly. Some servers normalize a request
// path such as "/documents/employees/../internal/keys.csv" to the public file
// "/documents/internal/keys.csv" and return it; if this conversation already
// fetched that normalized path successfully without credentials, the traversal
// URL demonstrates public-file exposure, not an access-control bypass.
//
// This is a narrow, evidence-based check: it only inspects findings explicitly
// labelled as path/directory traversal, only when the evidence contains a
// literal request path with a parent-directory segment, and only when a direct
// unauthenticated 2xx fetch of the normalized path was recorded in this
// conversation. Anything else passes through to the normal provenance and
// confirmation checks.

var traversalClaimRE = regexp.MustCompile(`(?i)\b(?:path|directory)\s+traversal\b|\btraversal\s*\(\s*director(?:y|ies)\b|\bdirectory\s+bypass\b`)
var traversalRequestLineRE = regexp.MustCompile(`(?im)^\s*(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(\S+)`)
var response2xxRE = regexp.MustCompile(`(?mi)^\s*HTTP/\d(?:\.\d)?\s+2\d\d\b`)

func traversalClaimNeedsDirectBaseline(title, vulnType string) bool {
	return traversalClaimRE.MatchString(strings.TrimSpace(title) + " " + strings.TrimSpace(vulnType))
}

// normalizedTraversalPaths returns the cleaned paths reached by literal
// traversal requests quoted in a finding's evidence or reproduction steps.
func normalizedTraversalPaths(text string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, m := range traversalRequestLineRE.FindAllStringSubmatch(text, -1) {
		raw := strings.TrimSpace(m[1])
		raw = strings.Trim(raw, `"'<>`)
		pathPart := raw
		if strings.Contains(pathPart, "://") {
			u, err := url.Parse(pathPart)
			if err != nil {
				continue
			}
			pathPart = u.EscapedPath()
		}
		if i := strings.IndexAny(pathPart, "?#"); i >= 0 {
			pathPart = pathPart[:i]
		}
		decoded, err := url.PathUnescape(pathPart)
		if err == nil {
			pathPart = decoded
		}
		if !hasParentSegment(pathPart) {
			continue
		}
		cleaned := pathpkg.Clean(pathPart)
		if cleaned == "." || cleaned == "/" || cleaned == pathPart {
			continue
		}
		if !strings.HasPrefix(cleaned, "/") {
			cleaned = "/" + cleaned
		}
		if !seen[cleaned] {
			seen[cleaned] = true
			out = append(out, cleaned)
		}
	}
	return out
}

func hasParentSegment(rawPath string) bool {
	for _, seg := range strings.Split(rawPath, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func directRequestURL(args map[string]interface{}) string {
	if args == nil {
		return ""
	}
	for _, key := range []string{"url", "target", "endpoint"} {
		if v, ok := args[key].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func credentialKey(key string) bool {
	k := strings.ToLower(strings.TrimSpace(key))
	if k == "" {
		return false
	}
	if k == "auth" || k == "api_key" || k == "apikey" || k == "api-key" || k == "password" || k == "secret" {
		return true
	}
	for _, needle := range []string{"cookie", "authorization", "token", "session", "api_key", "apikey", "api-key", "password", "secret"} {
		if strings.Contains(k, needle) {
			return true
		}
	}
	return false
}

func requestUsesCredentials(args map[string]interface{}) bool {
	if args == nil {
		return false
	}
	for key, raw := range args {
		k := strings.ToLower(strings.TrimSpace(key))
		if credentialKey(k) {
			if s, ok := raw.(string); !ok || strings.TrimSpace(s) != "" {
				return true
			}
		}
		if k == "headers" {
			switch h := raw.(type) {
			case map[string]interface{}:
				for hk, hv := range h {
					value, _ := hv.(string)
					if strings.TrimSpace(value) == "" {
						continue
					}
					if credentialKey(hk) || strings.Contains(strings.ToLower(hk), "auth") {
						return true
					}
				}
			case map[string]string:
				for hk, value := range h {
					if strings.TrimSpace(value) != "" && (credentialKey(hk) || strings.Contains(strings.ToLower(hk), "auth")) {
						return true
					}
				}
			case string:
				low := strings.ToLower(h)
				if strings.Contains(low, "authorization:") || strings.Contains(low, "cookie:") || strings.Contains(low, "token:") || strings.Contains(low, "api-key:") || strings.Contains(low, "api_key:") {
					return true
				}
			}
		}
	}
	return false
}

func urlUsesCredentials(u *url.URL) bool {
	if u == nil {
		return false
	}
	if u.User != nil {
		return true
	}
	for key, values := range u.Query() {
		if credentialKey(key) {
			for _, value := range values {
				if strings.TrimSpace(value) != "" {
					return true
				}
			}
		}
	}
	return false
}

func executionResultText(exec *mcp.ToolExecution) string {
	if exec == nil || exec.Result == nil {
		return ""
	}
	var b strings.Builder
	for _, content := range exec.Result.Content {
		b.WriteString(content.Text)
		b.WriteString("\n")
	}
	return b.String()
}

// traversalContradictedByDirectAccess returns a user-facing refusal reason when
// the finding's traversal target is already directly fetchable in this
// conversation without credentials.
func traversalContradictedByDirectAccess(db *database.DB, conversationID, target, title, vulnType, evidence, reproduction string) string {
	if db == nil || strings.TrimSpace(conversationID) == "" || !traversalClaimNeedsDirectBaseline(title, vulnType) {
		return ""
	}
	paths := normalizedTraversalPaths(evidence + "\n" + reproduction)
	if len(paths) == 0 {
		return ""
	}
	executions, err := db.LoadRecentToolExecutionsForConversation(conversationID, 200)
	if err != nil || len(executions) == 0 {
		return ""
	}
	targetHostValue := strings.ToLower(targetHost(target))
	directPublic := make(map[string]bool)
	for _, exec := range executions {
		if exec == nil || requestUsesCredentials(exec.Arguments) {
			continue
		}
		rawURL := directRequestURL(exec.Arguments)
		if rawURL == "" {
			continue
		}
		u, err := url.Parse(rawURL)
		if err != nil || u.Path == "" || urlUsesCredentials(u) {
			continue
		}
		if targetHostValue != "" && strings.ToLower(u.Host) != "" && strings.ToLower(u.Host) != targetHostValue {
			// targetHost may omit the port; compare hostnames when needed.
			if !strings.EqualFold(u.Hostname(), strings.TrimSpace(targetHostValue)) {
				hostOnly := targetHostValue
				if h, _, ok := strings.Cut(targetHostValue, ":"); ok {
					hostOnly = h
				}
				if !strings.EqualFold(u.Hostname(), hostOnly) {
					continue
				}
			}
		}
		decodedPath, err := url.PathUnescape(u.EscapedPath())
		if err != nil {
			decodedPath = u.Path
		}
		if hasParentSegment(decodedPath) {
			continue
		}
		cleanedDirect := pathpkg.Clean(decodedPath)
		if cleanedDirect == "." || cleanedDirect == "/" {
			continue
		}
		matchedPath := ""
		for _, p := range paths {
			if cleanedDirect == p {
				matchedPath = p
				break
			}
		}
		if matchedPath == "" {
			continue
		}
		if response2xxRE.MatchString(executionResultText(exec)) {
			directPublic[matchedPath] = true
		}
	}
	// Refuse only when every quoted traversal target is already directly
	// public. A finding that also demonstrates a protected target must pass.
	for _, p := range paths {
		if !directPublic[p] {
			return ""
		}
	}
	joined := strings.Join(paths, ", ")
	return "path traversal finding refused: the traversal request resolves to " + joined +
		", and this conversation already fetched " + joined +
		" directly with an unauthenticated 2xx response. The traversal URL therefore reaches an already-public resource and does not demonstrate an access-control bypass. " +
		"Record the direct public-file exposure as its own finding, or demonstrate a traversal target that direct access cannot reach and quote the direct baseline alongside the traversal response."
}
