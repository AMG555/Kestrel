// Package codereview performs deterministic, local-only heuristic review of a
// caller-supplied unified diff.
//
// It never executes code, reads a repository, or sends a network request. The
// analyzer parses added lines from unified diff hunks and matches a small
// catalog of high-signal security anti-patterns. Results are regex-based leads,
// not proof of a vulnerability and not a substitute for dataflow analysis or
// dynamic testing: every match requires human or agent review in context.
//
// Secret-rule excerpts are never returned, and excerpts for other rules are
// bounded, sanitized and redacted for common credential shapes.
package codereview

import (
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// MaxDiffBytes is the maximum diff prefix analyzed. Larger inputs are
	// truncated to this many bytes and reported as diff_truncated.
	MaxDiffBytes = 1 << 20

	maxAddedLinesScanned = 20000
	maxFiles             = 200
	maxFindings          = 200
	maxLineScanBytes     = 4096
	maxExcerptRunes      = 160
	maxPathBytes         = 512
)

// Closed risk-category vocabulary for review rules.
const (
	CategoryInjection        = "injection"
	CategoryXSS              = "xss"
	CategorySecrets          = "secrets"
	CategoryCrypto           = "crypto"
	CategoryDeserialization  = "deserialization"
	CategorySSRF             = "ssrf"
	CategoryFileAccess       = "file_access"
	CategoryMisconfiguration = "misconfiguration"
)

// Closed confidence vocabulary for leads.
const (
	ConfidenceHigh   = "high"
	ConfidenceMedium = "medium"
	ConfidenceLow    = "low"
)

// Input is a caller-supplied unified diff.
type Input struct {
	Diff string
}

// FileSummary describes one file header seen in the diff.
type FileSummary struct {
	Path         string `json:"path"`
	AddedLines   int    `json:"added_lines"`
	RemovedLines int    `json:"removed_lines"`
	Leads        int    `json:"leads"`
	Binary       bool   `json:"binary,omitempty"`
}

// Finding is one rule match on an added line. Excerpt is omitted for secret
// rules and is bounded and redacted otherwise.
type Finding struct {
	RuleID     string `json:"rule_id"`
	Category   string `json:"category"`
	Confidence string `json:"confidence"`
	Path       string `json:"path"`
	Line       int    `json:"line"`
	Excerpt    string `json:"excerpt,omitempty"`
}

// RuleInfo describes one matched rule in the output catalog.
type RuleInfo struct {
	ID             string `json:"id"`
	Title          string `json:"title"`
	Category       string `json:"category"`
	Confidence     string `json:"confidence"`
	Recommendation string `json:"recommendation"`
}

// Result is the deterministic output of one Analyze call.
type Result struct {
	Files            []FileSummary `json:"files"`
	Findings         []Finding     `json:"leads"`
	RuleCatalog      []RuleInfo    `json:"rule_catalog"`
	DiffScannedBytes int           `json:"diff_scanned_bytes"`
	HunksParsed      int           `json:"hunks_parsed"`
	AddedLines       int           `json:"added_lines"`
	RemovedLines     int           `json:"removed_lines"`
	DiffTruncated    bool          `json:"diff_truncated,omitempty"`
	Truncated        bool          `json:"truncated,omitempty"`
}

type rule struct {
	info          RuleInfo
	match         func(string) bool
	redactExcerpt bool
}

var (
	reHunkHeader     = regexp.MustCompile(`^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@`)
	reGenericSecret  = regexp.MustCompile(`(?i)(?:\b|["'])([A-Za-z_][A-Za-z0-9_-]{0,48})["']?\s*[:=]\s*["']([^"'\r\n]{8,256})["']`)
	reSecretMaskKey  = regexp.MustCompile(`(?i)((?:password|passwd|secret|token|api[_-]?key|access[_-]?key|authorization|cookie)["']?\s*[:=]\s*["']?)([^"'\s,;&]+)`)
	reSecretMaskURL  = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@`)
	reKnownTokenMask = regexp.MustCompile(`\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b|\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b|\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
)

var rules = buildRules()

func buildRules() []rule {
	return []rule{
		regexRule("private_key_block", "Private key block committed", CategorySecrets, ConfidenceHigh,
			"Remove the key from history, rotate it and load secrets from a secret manager.",
			`-{5}BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-{5}`, ""),
		regexRule("aws_access_key_id", "AWS access key identifier added", CategorySecrets, ConfidenceHigh,
			"Revoke and rotate the key if active; never commit credentials.",
			`\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b`, ""),
		regexRule("github_token", "GitHub token added", CategorySecrets, ConfidenceHigh,
			"Revoke the token, audit its use and load tokens from the environment or secret store.",
			`\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b`, ""),
		regexRule("credential_url", "Credentials embedded in URL", CategorySecrets, ConfidenceMedium,
			"Remove the credential from the URL and use a secret manager or authenticated client configuration.",
			`(?i)\b(?:https?|ftp)://[^/\s:@]{1,64}:[^/\s@]{1,128}@[A-Za-z0-9._~-]+`, ""),
		{
			info: RuleInfo{
				ID:             "hardcoded_secret_assignment",
				Title:          "Hard-coded secret-like assignment",
				Category:       CategorySecrets,
				Confidence:     ConfidenceMedium,
				Recommendation: "Move secrets out of source code, rotate exposed values and add secret scanning to CI.",
			},
			match:         matchGenericSecret,
			redactExcerpt: true,
		},
		regexRule("sql_string_interpolation", "SQL query built with string interpolation", CategoryInjection, ConfidenceMedium,
			"Use parameterized queries or an ORM binding instead of concatenating values into SQL.",
			`(?i)\b(?:select|insert|update|delete)\b[^\n]{0,240}(?:["'\x60]\s*\+|\+\s*["'\x60A-Za-z_$]|%\s*[sv]|%\([A-Za-z_][A-Za-z0-9_]*\)s|\$\{[^}]{1,80}\}|\{[A-Za-z_][^}]{0,80}\}|\$(?:[A-Za-z_][A-Za-z0-9_]*|\{)|f["'\x60])`, ""),
		regexRule("shell_command_execution", "Shell or command execution API", CategoryInjection, ConfidenceMedium,
			"Use argument-array process APIs, allow-list inputs and avoid shell interpretation of untrusted data.",
			`(?i)(?:\bos\.(?:system|popen)\s*\(|\bsubprocess\.(?:run|call|popen|check_output|check_call)\s*\([^)\n]*shell\s*=\s*true|\bchild_process\.exec(?:sync)?\s*\(|\bexecsync\s*\(|\bruntime\.getruntime\(\)\.exec\s*\(|\bprocessbuilder\s*\(|\bexec\.command(?:context)?\s*\([^)\n]*["'\x60](?:/bin/)?(?:sh|bash|cmd(?:\.exe)?|powershell(?:\.exe)?)["'\x60]\s*,\s*["'\x60]-c["'\x60]|\b(?:system|passthru|shell_exec)\s*\()`, ""),
		regexRule("dynamic_code_execution", "Dynamic code evaluation", CategoryInjection, ConfidenceMedium,
			"Avoid evaluating dynamic strings; use a safe data format or explicit dispatch table and validate input.",
			`(?i)(?:\beval\s*\(|\bexec\s*\(|\bnew\s+function\s*\(|\bsettimeout\s*\(\s*["'\x60]|\bsetinterval\s*\(\s*["'\x60])`, ""),
		regexRule("dom_xss_sink", "Dynamic HTML sink assignment", CategoryXSS, ConfidenceMedium,
			"Use textContent/DOM APIs or a context-aware sanitizer; avoid writing untrusted data into HTML sinks.",
			`(?i)(?:\.(?:innerhtml|outerhtml)\s*=\s*(?:[^"'\x60\s]|\x60[^\x60]*\$\{)|\bdocument\.write\s*\(|\bdangerouslysetinnerhtml\b|\bv-html\s*=|\.insertadjacenthtml\s*\()`, ""),
		regexRule("template_unescaped_output", "Unescaped template output", CategoryXSS, ConfidenceLow,
			"Keep template auto-escaping enabled; sanitize only with a vetted HTML sanitizer when raw markup is required.",
			`(?:\|\s*safe\b|\bMarkup\s*\(|\{!!|!!\}|<%-)`, ""),
		regexRule("weak_hash_algorithm", "Weak hash algorithm", CategoryCrypto, ConfidenceMedium,
			"Use a strong hash for security purposes (bcrypt/Argon2/scrypt for passwords, SHA-256+ for integrity).",
			`(?i)(?:\b(?:md5|sha1)\s*\(|\bhashlib\.(?:md5|sha1)\b|\bcreatehash\s*\(\s*["'](?:md5|sha1)["']|\bgetinstance\s*\(\s*["'](?:md5|sha-?1)["']|\b(?:md5|sha1)\.new\s*\()`, ""),
		regexRule("insecure_cipher_or_mode", "Weak cipher or ECB mode", CategoryCrypto, ConfidenceMedium,
			"Use an authenticated cipher (AES-GCM or ChaCha20-Poly1305) and a random nonce.",
			`(?i)(?:\b(?:des|3des|rc4|rc2|blowfish)\b|\b(?:aes/)?ecb\b|\bmode_ecb\b|["'](?:des|desede|rc4|aes/ecb/[a-z0-9]+)["'])`, ""),
		regexRule("tls_verification_disabled", "TLS certificate verification disabled", CategoryMisconfiguration, ConfidenceHigh,
			"Re-enable certificate and hostname verification; configure a trusted CA bundle instead.",
			`(?i)(?:insecureskipverify\s*:\s*true|\bverify\s*=\s*false\b|\brejectunauthorized\s*:\s*false|\bnode_tls_reject_unauthorized\s*=\s*["']?0|curlopt_ssl_verifypeer\s*,\s*(?:0|false)|_create_unverified_context|\btrustallcerts\b|\bcert_none\b|\bcheck_hostname\s*=\s*false)`, ""),
		regexRule("cors_wildcard", "Permissive wildcard CORS configuration", CategoryMisconfiguration, ConfidenceMedium,
			"Restrict allowed origins to an explicit allow-list; avoid reflecting arbitrary origins with credentials.",
			`(?i)(?:access-control-allow-origin["']?\s*[:=]\s*["']\*["']|access-control-allow-origin["']\s*,\s*["']\*["']|allow_origins\s*=\s*\[\s*["']\*["']\s*\]|origin\s*:\s*["']\*["']|alloworigins\s*:\s*\[\]string\{[^}]*"\*"|allow_origins\s*:\s*\[\s*["']\*["']\s*\]|cors_allow_all_origins\s*=\s*true)`, ""),
		regexRule("debug_mode_enabled", "Debug mode enabled", CategoryMisconfiguration, ConfidenceLow,
			"Disable debug mode outside local development and ensure stack traces are not exposed.",
			`(?i)(?:app\.run\s*\([^)\n]*debug\s*=\s*true|\bdebug\s*=\s*true\b|\bdebug\s*:\s*true\b)`, ""),
		regexRule("unsafe_deserialization", "Unsafe deserialization API", CategoryDeserialization, ConfidenceMedium,
			"Do not deserialize untrusted data with native object serializers; use a safe data format and validate it.",
			`(?i)(?:\b(?:pickle|_pickle|cpickle)\.loads?\s*\(|\bmarshal\.loads?\s*\(|\byaml\.load\s*\(|\bjsonpickle\.decode\s*\(|\bunserialize\s*\(|\bobjectinputstream\s*\(|\bbinaryformatter\b|\bserialize\.unserialize\s*\()`, `(?i)(?:loader\s*=\s*yaml\.safe(?:loader|roundtriploader)?|safe_load\s*\()`),
		regexRule("dynamic_url_fetch", "Outbound request to a dynamic URL", CategorySSRF, ConfidenceLow,
			"Validate and allow-list destination hosts/schemes, block private and metadata addresses, and avoid following redirects blindly.",
			`(?i)\b(?:requests\.(?:get|post|put|delete|head|patch|request)|httpx\.(?:get|post|put|delete|head|patch|request)|axios(?:\.(?:get|post|put|delete|head|patch|request))?|urllib\.request\.urlopen|urlopen|http\.(?:get|post|getjson|newrequest)|fetch)\s*\(\s*(?:[a-z_$][a-z0-9_$.]*(?:\s*\+|\s*\)|\s*,)|f["'\x60][^"'\x60]*(?:\{|%)|\$\{|["'][^"'\n]*["']\s*\+|\x60[^\x60]*\$\{)`, ""),
		regexRule("dynamic_file_path", "File API called with a dynamic path", CategoryFileAccess, ConfidenceLow,
			"Canonicalize and confine file paths to an allowed root; reject traversal sequences and untrusted absolute paths.",
			`(?i)\b(?:open|readfile(?:sync)?|sendfile|createreadstream|os\.open|ioutil\.readfile|os\.readfile|file_get_contents|fopen|file\.open)\s*\([^)\n]*(?:req(?:uest)?\.(?:query|params|body|headers)|r\.url\.query|request\.args|request\.form|params\[|\.\.\/|\$\{|\+\s*[a-z_$])`, ""),
	}
}

func regexRule(id, title, category, confidence, recommendation, pattern, excludePattern string) rule {
	matcher := regexp.MustCompile(pattern)
	var exclude *regexp.Regexp
	if excludePattern != "" {
		exclude = regexp.MustCompile(excludePattern)
	}
	return rule{
		info: RuleInfo{
			ID:             id,
			Title:          title,
			Category:       category,
			Confidence:     confidence,
			Recommendation: recommendation,
		},
		match: func(line string) bool {
			if exclude != nil && exclude.MatchString(line) {
				return false
			}
			return matcher.MatchString(line)
		},
		redactExcerpt: category == CategorySecrets,
	}
}

func matchGenericSecret(line string) bool {
	for _, match := range reGenericSecret.FindAllStringSubmatch(line, 8) {
		if len(match) < 3 {
			continue
		}
		if looksLikeSecretKey(match[1]) && !isPlaceholderSecretValue(match[2]) {
			return true
		}
	}
	return false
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

type analyzer struct {
	result       *Result
	files        map[string]*FileSummary
	rulesActive  bool
	addedScanned int
	seen         map[string]bool
	matched      map[string]RuleInfo
}

// Analyze scans added lines in a unified diff and returns deterministic
// redacted review leads. No code is executed and no repository or network is
// accessed.
func Analyze(in Input) Result {
	result := Result{
		Files:       []FileSummary{},
		Findings:    []Finding{},
		RuleCatalog: []RuleInfo{},
	}
	raw := in.Diff
	if len(raw) > MaxDiffBytes {
		raw = raw[:MaxDiffBytes]
		result.DiffTruncated = true
	}
	result.DiffScannedBytes = len(raw)
	if raw == "" {
		return result
	}
	a := &analyzer{
		result:      &result,
		files:       make(map[string]*FileSummary),
		rulesActive: true,
		seen:        make(map[string]bool),
		matched:     make(map[string]RuleInfo),
	}

	text := strings.ToValidUTF8(string(raw), "\uFFFD")
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	lines := strings.Split(text, "\n")

	currentPath := ""
	var currentFile *FileSummary
	oldPath := ""
	newLine := 0

	for i := 0; i < len(lines); {
		line := lines[i]
		if reHunkHeader.MatchString(line) {
			oldCount, newCount, newStart, ok := parseHunkHeader(line)
			if ok {
				result.HunksParsed++
				newLine = newStart
				i++
				oldRemain, newRemain := oldCount, newCount
				for (oldRemain > 0 || newRemain > 0) && i < len(lines) {
					l := lines[i]
					if strings.HasPrefix(l, "\\") {
						i++
						continue
					}
					switch {
					case strings.HasPrefix(l, "+") && newRemain > 0:
						if currentPath == "" {
							currentPath = "<unknown>"
							if currentFile == nil {
								currentFile = a.ensureFile(currentPath)
							}
						}
						a.scanAdded(currentPath, newLine, l[1:], currentFile)
						newLine++
						newRemain--
						i++
					case strings.HasPrefix(l, "-") && oldRemain > 0:
						if currentFile != nil {
							currentFile.RemovedLines++
						}
						result.RemovedLines++
						oldRemain--
						i++
					case (strings.HasPrefix(l, " ") || l == "") && oldRemain > 0 && newRemain > 0:
						oldRemain--
						newRemain--
						newLine++
						i++
					default:
						oldRemain, newRemain = 0, 0
					}
				}
				continue
			}
		}

		switch {
		case strings.HasPrefix(line, "diff --git "):
			if p := parseDiffGitPath(line); p != "" {
				currentPath = p
				currentFile = a.ensureFile(p)
				oldPath = ""
			}
			i++
		case strings.HasPrefix(line, "--- "):
			oldPath = parsePatchHeaderPath(line)
			i++
		case strings.HasPrefix(line, "+++ "):
			p := parsePatchHeaderPath(line)
			if p == "" {
				p = oldPath
			}
			if p != "" {
				currentPath = p
				currentFile = a.ensureFile(p)
			}
			oldPath = ""
			i++
		case strings.HasPrefix(line, "Binary files "):
			if p := parseBinaryPath(line); p != "" {
				currentPath = p
				f := a.ensureFile(p)
				if f != nil {
					f.Binary = true
				}
				currentFile = f
			}
			i++
		case line == "GIT binary patch":
			if currentPath != "" {
				f := a.ensureFile(currentPath)
				if f != nil {
					f.Binary = true
				}
				currentFile = f
			}
			i++
		default:
			i++
		}
	}

	a.finish()
	return result
}

func (a *analyzer) ensureFile(p string) *FileSummary {
	if p == "" {
		p = "<unknown>"
	}
	if f, ok := a.files[p]; ok {
		return f
	}
	if len(a.files) >= maxFiles {
		a.result.Truncated = true
		return nil
	}
	f := &FileSummary{Path: p}
	a.files[p] = f
	return f
}

func (a *analyzer) scanAdded(p string, line int, content string, file *FileSummary) {
	if file != nil {
		file.AddedLines++
	}
	a.result.AddedLines++
	if !a.rulesActive || file == nil {
		return
	}
	if a.addedScanned >= maxAddedLinesScanned {
		a.result.Truncated = true
		a.rulesActive = false
		return
	}
	a.addedScanned++
	scan := content
	if len(scan) > maxLineScanBytes {
		scan = truncateUTF8(scan, maxLineScanBytes)
		a.result.Truncated = true
	}
	for _, r := range rules {
		if !r.match(scan) {
			continue
		}
		key := p + "\x00" + strconv.Itoa(line) + "\x00" + r.info.ID
		if a.seen[key] {
			continue
		}
		if len(a.result.Findings) >= maxFindings {
			a.result.Truncated = true
			a.rulesActive = false
			break
		}
		a.seen[key] = true
		finding := Finding{
			RuleID:     r.info.ID,
			Category:   r.info.Category,
			Confidence: r.info.Confidence,
			Path:       p,
			Line:       line,
		}
		if !r.redactExcerpt {
			finding.Excerpt = sanitizeExcerpt(content)
		}
		a.result.Findings = append(a.result.Findings, finding)
		file.Leads++
		a.matched[r.info.ID] = r.info
	}
}

func (a *analyzer) finish() {
	files := make([]FileSummary, 0, len(a.files))
	for _, f := range a.files {
		files = append(files, *f)
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	a.result.Files = files

	sort.Slice(a.result.Findings, func(i, j int) bool {
		fi, fj := a.result.Findings[i], a.result.Findings[j]
		if fi.Path != fj.Path {
			return fi.Path < fj.Path
		}
		if fi.Line != fj.Line {
			return fi.Line < fj.Line
		}
		return fi.RuleID < fj.RuleID
	})

	catalog := make([]RuleInfo, 0, len(a.matched))
	for _, info := range a.matched {
		catalog = append(catalog, info)
	}
	sort.Slice(catalog, func(i, j int) bool { return catalog[i].ID < catalog[j].ID })
	a.result.RuleCatalog = catalog
}

func parseHunkHeader(line string) (oldCount, newCount, newStart int, ok bool) {
	matches := reHunkHeader.FindStringSubmatch(line)
	if len(matches) < 5 {
		return 0, 0, 0, false
	}
	oldCount = 1
	if matches[2] != "" {
		n, err := strconv.Atoi(matches[2])
		if err != nil || n < 0 {
			return 0, 0, 0, false
		}
		oldCount = n
	}
	start, err := strconv.Atoi(matches[3])
	if err != nil || start < 0 {
		return 0, 0, 0, false
	}
	newStart = start
	newCount = 1
	if matches[4] != "" {
		n, err := strconv.Atoi(matches[4])
		if err != nil || n < 0 {
			return 0, 0, 0, false
		}
		newCount = n
	}
	return oldCount, newCount, newStart, true
}

func parseDiffGitPath(line string) string {
	rest := strings.TrimSpace(strings.TrimPrefix(line, "diff --git "))
	if rest == "" {
		return ""
	}
	if idx := strings.LastIndex(rest, " b/"); idx >= 0 {
		return sanitizePath(rest[idx+3:])
	}
	fields := strings.Fields(rest)
	if len(fields) >= 2 {
		return sanitizeHeaderPath(fields[len(fields)-1])
	}
	return ""
}

func parseBinaryPath(line string) string {
	rest := strings.TrimSpace(strings.TrimPrefix(line, "Binary files "))
	rest = strings.TrimSuffix(rest, " differ")
	if idx := strings.LastIndex(rest, " and "); idx >= 0 {
		return sanitizeHeaderPath(strings.TrimSpace(rest[idx+5:]))
	}
	return ""
}

func parsePatchHeaderPath(line string) string {
	rest := strings.TrimSpace(line[4:])
	if strings.HasPrefix(rest, `"`) {
		if unquoted, err := unquoteGitPath(rest); err == nil {
			return sanitizeHeaderPath(unquoted)
		}
	}
	if idx := strings.IndexByte(rest, '\t'); idx >= 0 {
		rest = rest[:idx]
	}
	return sanitizeHeaderPath(strings.TrimSpace(rest))
}

func unquoteGitPath(s string) (string, error) {
	if len(s) < 2 || s[0] != '"' {
		return s, nil
	}
	end := 1
	for end < len(s) {
		if s[end] == '\\' {
			end += 2
			continue
		}
		if s[end] == '"' {
			break
		}
		end++
	}
	if end >= len(s) {
		return strings.Trim(s, `"`), nil
	}
	return strconv.Unquote(s[:end+1])
}

func sanitizeHeaderPath(p string) string {
	if p == "" || p == "/dev/null" {
		return ""
	}
	if strings.HasPrefix(p, "a/") || strings.HasPrefix(p, "b/") {
		p = p[2:]
	}
	return sanitizePath(p)
}

func sanitizePath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" || p == "/dev/null" {
		return ""
	}
	p = strings.ReplaceAll(p, "\\", "/")
	p = strings.TrimPrefix(p, "./")
	clean := path.Clean(p)
	if clean == "." || clean == "" {
		return ""
	}
	var b strings.Builder
	for _, r := range clean {
		if unicode.IsControl(r) {
			continue
		}
		b.WriteRune(r)
	}
	clean = b.String()
	if len(clean) > maxPathBytes {
		clean = truncateUTF8(clean, maxPathBytes)
	}
	return clean
}

func sanitizeExcerpt(line string) string {
	line = strings.TrimSpace(line)
	if line == "" {
		return ""
	}
	line = reSecretMaskURL.ReplaceAllString(line, "${1}[redacted]@")
	line = reKnownTokenMask.ReplaceAllString(line, "[redacted]")
	line = reSecretMaskKey.ReplaceAllString(line, "${1}[redacted]")
	line = strings.Map(func(r rune) rune {
		switch {
		case r == '\t' || r == '\r' || r == '\n':
			return ' '
		case unicode.IsControl(r):
			return -1
		default:
			return r
		}
	}, line)
	line = strings.Join(strings.Fields(line), " ")
	if utf8.RuneCountInString(line) > maxExcerptRunes {
		line = truncateRunes(line, maxExcerptRunes) + "..."
	}
	return line
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	if maxBytes <= 0 {
		return ""
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	count := 0
	for i := range s {
		if count == maxRunes {
			return s[:i]
		}
		count++
	}
	return s
}
