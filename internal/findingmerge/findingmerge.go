// Package findingmerge decides deterministically whether a newly recorded
// finding describes the same observation as a record that already exists.
//
// It exists because two titles for one exposed file are two report lines. An
// agent that re-describes a finding it already recorded ("Public Exposure of
// 4400+ SSH Private Keys" then "Exposed SSH Private Keys - 4401 ...") produces a
// fingerprinted record with a different title and therefore a different
// fingerprint; the exact-fingerprint dedupe in the store cannot see them as one.
//
// The rule here is deliberately narrow and auditable:
//
//   - the two findings must name the same target (normalized host+path) and,
//     when both carry a vulnerability type, agree on that type;
//   - their evidence must share distinctive lines (24+ characters after case,
//     whitespace and ANSI normalization, ignoring the volatile Date response
//     header), with either 60% containment of the smaller evidence or 0.40
//     Jaccard overlap; and
//   - at least three lines must be shared, so two short boilerplate headers
//     ("HTTP/1.1 200 OK", "content-type: text/html") can never merge two issues.
//
// It never guesses from titles and never uses a model. A merge decision is a
// fact about bytes two records both quote, not a judgement about wording.
package findingmerge

import (
	"net/url"
	"regexp"
	"strings"
)

// DefaultContainment is the fraction of the smaller finding's distinctive
// evidence lines that must appear in the larger for the pair to be the same
// observation.
const DefaultContainment = 0.60

// DefaultJaccard is the alternative overlap threshold (symmetric).
const DefaultJaccard = 0.40

// MinSharedLines keeps two findings that quote the same generic headers from
// being merged.
const MinSharedLines = 3

// minLineLen mirrors the provenance gate: shorter lines are status words or
// bare URLs that any request for the target would produce.
const minLineLen = 24

var ansiEscape = regexp.MustCompile(`\x1b\[[0-9;]*[A-Za-z]`)

var spaces = regexp.MustCompile(`\s+`)

// Candidate is the part of a finding the comparison reads.
type Candidate struct {
	Title    string
	Target   string
	Type     string
	Evidence string
}

// Result explains a match so a caller can record why two findings were merged.
type Result struct {
	Match       bool
	Containment float64
	Jaccard     float64
	Shared      int
	Reason      string
}

// Compare reports whether a and b describe the same observation.
func Compare(a, b Candidate, containment, jaccard float64) Result {
	if containment <= 0 {
		containment = DefaultContainment
	}
	if jaccard <= 0 {
		jaccard = DefaultJaccard
	}
	ta, tb := NormalizeTarget(a.Target), NormalizeTarget(b.Target)
	if ta == "" || tb == "" || ta != tb {
		return Result{Reason: "different target"}
	}
	if !typesCompatible(a.Type, b.Type) {
		return Result{Reason: "different vulnerability type"}
	}
	la, lb := distinctiveLines(a.Evidence), distinctiveLines(b.Evidence)
	if len(la) == 0 || len(lb) == 0 {
		return Result{Reason: "no distinctive evidence"}
	}
	shared := 0
	for line := range la {
		if lb[line] {
			shared++
		}
	}
	if shared == 0 {
		return Result{Reason: "no shared evidence line"}
	}
	smaller := len(la)
	if len(lb) < smaller {
		smaller = len(lb)
	}
	union := len(la) + len(lb) - shared
	res := Result{
		Containment: float64(shared) / float64(smaller),
		Jaccard:     float64(shared) / float64(union),
		Shared:      shared,
	}
	if shared < MinSharedLines {
		res.Reason = "fewer than three shared distinctive lines"
		return res
	}
	if res.Containment >= containment || res.Jaccard >= jaccard {
		res.Match = true
		res.Reason = "same target and overlapping evidence"
		return res
	}
	res.Reason = "evidence differs"
	return res
}

// NormalizeTarget reduces a URL or endpoint target to a canonical locator.
// Absolute URLs become "host/path" (scheme, port, query, fragment and a trailing
// slash are dropped, so https://host/x? a=1 and http://host/x match while two
// different paths stay different). A relative endpoint target such as
// "GET /api/Feedbacks - id parameter" becomes "/api/feedbacks" so the HTTP
// method and prose suffix are not mistaken for a host. Targets that are only
// prose (no URL, path, host or host:port token) normalize to "".
func NormalizeTarget(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	// A target field often carries prose after the URL ("https://host/x (all
	// endpoints)") or two URLs. Take the first URL-shaped token.
	if i := strings.Index(raw, "://"); i >= 0 {
		start := i
		for start > 0 && !isSpace(raw[start-1]) && raw[start-1] != ',' && raw[start-1] != '(' {
			start--
		}
		token := raw[start:]
		if cut := strings.IndexAny(token, " \t\r\n,)"); cut >= 0 {
			token = token[:cut]
		}
		if u, err := url.Parse(token); err == nil && u.Hostname() != "" {
			host := strings.ToLower(u.Hostname())
			if p := strings.TrimRight(strings.ToLower(u.EscapedPath()), "/"); p != "" {
				return host + p
			}
			return host
		}
	}
	raw = stripHTTPMethod(raw)
	if raw == "" {
		return ""
	}
	// Bare host/path or relative endpoint. Take the first token before prose.
	token := raw
	if cut := strings.IndexAny(token, " \t\r\n,"); cut >= 0 {
		token = token[:cut]
	}
	if cut := strings.IndexAny(token, "?#"); cut >= 0 {
		token = token[:cut]
	}
	token = strings.TrimRight(token, "/")
	if token == "" {
		return ""
	}
	token = strings.ToLower(token)
	if strings.HasPrefix(token, "/") {
		return token
	}
	if !strings.ContainsAny(token, ".:/") {
		return ""
	}
	return token
}

var httpMethodPrefixes = []string{
	"GET ", "POST ", "PUT ", "PATCH ", "DELETE ", "HEAD ", "OPTIONS ", "TRACE ", "CONNECT ",
}

func stripHTTPMethod(raw string) string {
	upper := strings.ToUpper(raw)
	for _, prefix := range httpMethodPrefixes {
		if strings.HasPrefix(upper, prefix) {
			return strings.TrimSpace(raw[len(prefix):])
		}
	}
	return raw
}

// TargetsRelated reports whether two target fields label the same endpoint for
// the related-finding advisory. In addition to NormalizeTarget equality it
// treats a relative endpoint path ("GET /api/Feedbacks" -> "/api/feedbacks") as
// related to an absolute URL ending with the same path. It is deliberately not
// used to decide an automatic merge.
func TargetsRelated(a, b string) bool {
	ta, tb := NormalizeTarget(a), NormalizeTarget(b)
	if ta == "" || tb == "" {
		return false
	}
	if ta == tb {
		return true
	}
	if strings.HasPrefix(ta, "/") == strings.HasPrefix(tb, "/") {
		return false
	}
	relative, absolute := ta, tb
	if strings.HasPrefix(tb, "/") {
		relative, absolute = tb, ta
	}
	if len(relative) <= 1 {
		return false
	}
	// Compare the relative path to the absolute URL's path component, so
	// host/foo/api/x does not match a relative /api/x on another directory.
	slash := strings.IndexByte(absolute, '/')
	return slash >= 0 && absolute[slash:] == relative
}

// TypesCompatible reports whether two vulnerability type labels name the same
// class of issue after normalization. An empty type on either side is treated
// as compatible so a re-description that omits the field can still merge; two
// explicit, different classes cannot.
func TypesCompatible(a, b string) bool {
	return typesCompatible(a, b)
}

// typesCompatible reports whether two records describe the same class of issue.
// An empty type on either side is treated as compatible so a re-description that
// omits the field can still merge; two explicit, different classes cannot. This
// keeps two findings that happen to quote the same baseline response (for
// example "Clickjacking" and "Information Disclosure") separate.
func typesCompatible(a, b string) bool {
	a = normalizeType(a)
	b = normalizeType(b)
	if a == "" || b == "" {
		return true
	}
	return a == b
}

// typeAliases maps common spellings and abbreviations onto one canonical class
// so a qualifier or synonym does not hide a re-description. The vocabulary is
// deliberately small and conservative: only classes whose names are
// unambiguous aliases are folded together.
var typeAliases = map[string]string{
	"xss":                              "xss",
	"cross site scripting":             "xss",
	"cross-site scripting":             "xss",
	"sqli":                             "sqli",
	"sql injection":                    "sqli",
	"csrf":                             "csrf",
	"cross site request forgery":       "csrf",
	"cross-site request forgery":       "csrf",
	"ssrf":                             "ssrf",
	"server side request forgery":      "ssrf",
	"server-side request forgery":      "ssrf",
	"xxe":                              "xxe",
	"xml external entity":              "xxe",
	"xml external entity injection":    "xxe",
	"idor":                             "idor",
	"insecure direct object reference": "idor",
	"rce":                              "rce",
	"remote code execution":            "rce",
	"broken access control":            "access control",
	"missing authorization":            "access control",
	"authorization bypass":             "access control",
	"access control":                   "access control",
}

func normalizeType(raw string) string {
	raw = strings.ToLower(strings.TrimSpace(raw))
	raw = spaces.ReplaceAllString(raw, " ")
	// Drop trailing parenthetical qualifiers such as "(XSS)" or
	// "(Boolean-based Blind)": the qualifier narrows one class, it does not
	// turn it into a different class. Repeating handles stacked qualifiers.
	for {
		open := strings.LastIndex(raw, "(")
		if open < 0 || !strings.HasSuffix(raw, ")") {
			break
		}
		prefix := strings.TrimSpace(raw[:open])
		if prefix == "" {
			break
		}
		raw = prefix
	}
	raw = strings.NewReplacer("–", "-", "—", "-", "_", " ").Replace(raw)
	raw = spaces.ReplaceAllString(strings.TrimSpace(raw), " ")
	if canonical, ok := typeAliases[raw]; ok {
		return canonical
	}
	return raw
}

func isSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n'
}

func distinctiveLines(evidence string) map[string]bool {
	out := make(map[string]bool)
	for _, line := range strings.Split(evidence, "\n") {
		line = ansiEscape.ReplaceAllString(line, "")
		line = spaces.ReplaceAllString(strings.TrimSpace(line), " ")
		line = strings.ToLower(line)
		if len(line) < minLineLen {
			continue
		}
		// Date changes between captures of the same resource and is not
		// evidence of what the resource returned; counting it lets two
		// different findings that merely re-quote the same response headers
		// merge on a volatile line.
		if strings.HasPrefix(line, "date:") {
			continue
		}
		out[line] = true
	}
	return out
}
