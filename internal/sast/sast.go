// Package sast performs deterministic, local-only static analysis of source
// files and repository trees.
//
// The analyzer is deliberately bounded: it walks regular files without
// following symlinks, skips generated/vendor/test-fixture directories, caps
// file sizes, files, total bytes, lines and findings, and never executes code
// or makes a network request. Rules are a closed, tested set of regex-based
// patterns plus a conservative same-file taint-lite pass that links common
// request-parameter sources to dangerous sinks through simple assignments.
//
// Results are review leads. They are not proof of exploitability, do not create
// findings and never count toward security coverage; every lead must be
// validated in context and through scoped testing.
package sast

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// MaxFileBytes is the maximum source file size analyzed. Larger files are
	// skipped and reported in the skipped-reason counts.
	MaxFileBytes = 1 << 20
	// MaxTotalBytes is the maximum aggregate source bytes read per scan.
	MaxTotalBytes = 32 << 20
	// MaxFiles is the maximum number of files analyzed per scan.
	MaxFiles = 2000
	// MaxFindings is the maximum number of leads returned per scan.
	MaxFindings = 500
	// MaxLineBytes is the maximum prefix of a line matched by a rule.
	MaxLineBytes = 4096
	// MaxExcerptRunes bounds any returned excerpt.
	MaxExcerptRunes = 160
	// MaxTaintedVars bounds the per-file same-file taint-lite variable map.
	MaxTaintedVars = 128
)

// Closed risk-category vocabulary, shared with code diff review.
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

// Closed confidence vocabulary.
const (
	ConfidenceHigh   = "high"
	ConfidenceMedium = "medium"
	ConfidenceLow    = "low"
)

// Skipped-reason vocabulary.
const (
	SkipUnsupported = "unsupported_type"
	SkipTooLarge    = "too_large"
	SkipBinary      = "binary"
	SkipSymlink     = "symlink"
	SkipUnreadable  = "unreadable"
	SkipExcludedDir = "excluded_directory"
	SkipCaps        = "scan_cap"
)

// Finding is one deterministic review lead. Secret-rule excerpts are always
// empty; other excerpts are bounded, sanitized and credential-redacted.
type Finding struct {
	RuleID     string     `json:"rule_id"`
	Title      string     `json:"title"`
	Category   string     `json:"category"`
	Confidence string     `json:"confidence"`
	Path       string     `json:"path"`
	Line       int        `json:"line"`
	Language   string     `json:"language"`
	Excerpt    string     `json:"excerpt,omitempty"`
	Source     *SourceRef `json:"source,omitempty"`
}

// SourceRef describes the same-file request-data source that reached a sink
// in the taint-lite pass. It is a heuristic linkage, not dataflow proof.
type SourceRef struct {
	Line    int    `json:"line"`
	Kind    string `json:"kind"`
	Excerpt string `json:"excerpt,omitempty"`
}

// RuleInfo describes one matched rule in the output catalog.
type RuleInfo struct {
	ID             string `json:"id"`
	Title          string `json:"title"`
	Category       string `json:"category"`
	Confidence     string `json:"confidence"`
	Recommendation string `json:"recommendation"`
}

// FileSummary describes one analyzed source file.
type FileSummary struct {
	Path     string `json:"path"`
	Language string `json:"language"`
	Lines    int    `json:"lines"`
	Bytes    int    `json:"bytes"`
	Leads    int    `json:"leads"`
}

// SkippedFile is a bounded note about a file that could not be analyzed.
// Contents are never included.
type SkippedFile struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// Summary aggregates deterministic counts for triage.
type Summary struct {
	FilesScanned int            `json:"files_scanned"`
	FilesSkipped int            `json:"files_skipped"`
	BytesScanned int64          `json:"bytes_scanned"`
	Leads        int            `json:"leads"`
	ByCategory   map[string]int `json:"by_category"`
	ByConfidence map[string]int `json:"by_confidence"`
	ByLanguage   map[string]int `json:"by_language"`
	SkipReasons  map[string]int `json:"skip_reasons"`
}

// Result is the deterministic output of one source scan.
type Result struct {
	Summary        Summary       `json:"summary"`
	Files          []FileSummary `json:"files"`
	Findings       []Finding     `json:"leads"`
	RuleCatalog    []RuleInfo    `json:"rule_catalog"`
	SkippedFiles   []SkippedFile `json:"skipped_files"`
	Truncated      bool          `json:"truncated"`
	FilesTruncated bool          `json:"files_truncated,omitempty"`
}

// Options bounds an explicit file/tree scan. Zero values use package defaults;
// values are capped at the package maximums.
type Options struct {
	MaxFiles      int
	MaxFileBytes  int
	MaxTotalBytes int64
	MaxFindings   int
}

type rule struct {
	info          RuleInfo
	languages     map[string]bool // nil applies to every supported language
	match         func(string) bool
	redactExcerpt bool
}

var taintRules = buildTaintRules()

var directRules = buildDirectRules()

func buildDirectRules() []rule {
	rules := []rule{
		regexRule("private_key_block", "Private key block committed", CategorySecrets, ConfidenceHigh,
			"Remove the key from history, rotate it and load secrets from a secret manager.",
			`-{5}BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-{5}`, ``, nil),
		regexRule("aws_access_key_id", "AWS access key identifier committed", CategorySecrets, ConfidenceHigh,
			"Revoke and rotate the key if active; never commit credentials.",
			`\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b`, ``, nil),
		regexRule("github_token", "GitHub token committed", CategorySecrets, ConfidenceHigh,
			"Revoke the token, audit its use and load tokens from the environment or secret store.",
			`\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b`, ``, nil),
		regexRule("slack_token", "Slack token committed", CategorySecrets, ConfidenceHigh,
			"Revoke the token and load it from a secret manager.",
			`\bxox[baprs]-[0-9A-Za-z-]{10,}\b`, ``, nil),
		regexRule("google_api_key", "Google API key committed", CategorySecrets, ConfidenceHigh,
			"Restrict and rotate the API key; load it from a secret manager.",
			`\bAIza[0-9A-Za-z_-]{35}\b`, ``, nil),
		regexRule("stripe_secret_key", "Stripe secret key committed", CategorySecrets, ConfidenceHigh,
			"Rotate the secret key immediately and move it to a secret manager.",
			`\bsk_live_[0-9A-Za-z]{20,}\b`, ``, nil),
		regexRule("credential_url", "Credentials embedded in URL", CategorySecrets, ConfidenceMedium,
			"Remove the credential from the URL and use a secret manager or authenticated client configuration.",
			`(?i)\b(?:https?|ftp|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^/\s:@]{1,64}:[^/\s@]{1,128}@[A-Za-z0-9._~-]+`, ``, nil),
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
			`(?i)(?:\b(?:select|insert|update|delete)\b[^\n]{0,240}(?:["'\x60]\s*\+|\+\s*["'\x60A-Za-z_$]|["']\s*%\s*\(?\s*[A-Za-z_$]|["']\.format\s*\(|\$\{[^}]{1,80}\}|\{[A-Za-z_][^}]{0,80}\}|\$(?:[A-Za-z_][A-Za-z0-9_]*|\{))|\b(?:fmt\.)?sprintf\s*\(\s*["'\x60][^"'\x60\n]*\b(?:select|insert|update|delete)\b[^"'\x60\n]*%[svdq][^"'\x60\n]*["'\x60]|\bstring\.format\s*\(\s*["'][^"'\n]*\b(?:select|insert|update|delete)\b[^"'\n]*["'][^\n]*%[sd]|\bf["'][^"'\n]*\b(?:select|insert|update|delete)\b[^"'\n]*\{)`, ``, langSet("python", "javascript", "go", "java", "csharp", "php", "ruby")),
		regexRule("shell_command_execution", "Shell or command execution API", CategoryInjection, ConfidenceMedium,
			"Use argument-array process APIs, allow-list inputs and avoid shell interpretation of untrusted data.",
			`(?i)(?:\bos\.(?:system|popen)\s*\(|\bsubprocess\.(?:run|call|popen|check_output|check_call)\s*\([^)\n]*shell\s*=\s*true|\bchild_process\.exec(?:sync)?\s*\(|\bexecsync\s*\(|\bruntime\.getruntime\(\)\.exec\s*\(|\bprocessbuilder\s*\(|\bexec\.command(?:context)?\s*\([^)\n]*["'\x60](?:/bin/)?(?:sh|bash|cmd(?:\.exe)?|powershell(?:\.exe)?)["'\x60]\s*,\s*["'\x60]-c["'\x60]|\b(?:system|passthru|shell_exec)\s*\(|\bexec\s*\(\s*["'\x60][^"'\x60]*['"\x60]\s*\)|\bnew\s+processbuilder\s*\(|\bprocess\.start\s*\()`, ``, langSet("python", "javascript", "go", "java", "csharp", "php", "ruby", "shell")),
		regexRule("dynamic_code_execution", "Dynamic code evaluation", CategoryInjection, ConfidenceMedium,
			"Avoid evaluating dynamic strings; use a safe data format or explicit dispatch table and validate input.",
			`(?i)(?:(?:^|[^A-Za-z0-9_$.])eval\s*\(|(?:^|[^A-Za-z0-9_$.])exec\s*\(|\bnew\s+function\s*\(|\bsettimeout\s*\(\s*["'\x60]|\bsetinterval\s*\(\s*["'\x60])`, ``, langSet("python", "javascript", "php", "ruby", "java")),
		regexRule("template_dynamic_parse", "Dynamic template string evaluation", CategoryInjection, ConfidenceLow,
			"Use static, trusted templates; pass untrusted values as escaped context data rather than template source.",
			`(?i)(?:\brender_template_string\s*\([^)\n]*(?:\+|%|\.format|\$\{)|\bjinja2\.template\s*\([^)\n]*(?:\+|%|\$\{)|\bejs\.render\s*\([^)\n]*(?:\+|\$\{)|\bhandlebars\.compile\s*\(\s*[^"'\x60\s]|\bnunjucks\.renderstring\s*\([^)\n]*(?:\+|%|\$\{)|\btext/template\b[^\n]*\.parse\s*\(\s*[^"'\x60\s])`, ``, langSet("python", "javascript", "go")),
		regexRule("dom_xss_sink", "Dynamic HTML sink assignment", CategoryXSS, ConfidenceMedium,
			"Use textContent/DOM APIs or a context-aware sanitizer; avoid writing untrusted data into HTML sinks.",
			`(?i)(?:\.(?:innerhtml|outerhtml)\s*=\s*(?:[^"'\x60\s]|\x60[^\x60]*\$\{)|\bdocument\.write\s*\(|\bdangerouslysetinnerhtml\b|\bv-html\s*=|\.insertadjacenthtml\s*\()`, ``, langSet("javascript", "python", "php", "ruby", "java", "csharp")),
		regexRule("nosql_query_injection", "NoSQL query built with request data", CategoryInjection, ConfidenceLow,
			"Validate request values against an allow-list of scalar types and reject query operators such as $where.",
			`(?i)(?:\.find\s*\(\s*\{[^}\n]*(?:\breq(?:uest)?\b|\binput\b|\$\{|\+)|\$where\s*[:=]\s*[^,\n]*(?:\breq(?:uest)?\b|\binput\b|\$\{|\+)|\$where\s*\([^)\n]*(?:\breq(?:uest)?\b|\binput\b|\$\{|\+|["'][^"'\n]*["']\s*\+)|\.where\s*\([^)\n]*(?:\breq(?:uest)?\b|\binput\b))`, ``, langSet("python", "javascript", "go", "java")),
		regexRule("ldap_injection", "LDAP filter built from request data", CategoryInjection, ConfidenceLow,
			"Escape LDAP filter metacharacters or use a safe filter builder with allow-listed attribute values.",
			`(?i)(?:(?:ldap|dircontext|initialdircontext)[^\n]{0,80}(?:search|filter)[^\n]{0,120}(?:\+|%s|\$\{)|filter\s*=\s*\([^)\n]*(?:uid=|cn=)[^)\n]*(?:\+|%s|\$\{))`, ``, langSet("python", "javascript", "go", "java", "csharp", "php", "ruby")),
		regexRule("csrf_protection_disabled", "CSRF protection disabled or exempted", CategoryMisconfiguration, ConfidenceLow,
			"Keep CSRF protection enabled for browser-authenticated state-changing requests; use explicit framework exemptions only for token-authenticated APIs.",
			`(?i)(?:\bcsrf[_-]?(?:protection|middleware|verify)?\s*[:=]\s*(?:false|disabled?|off)\b|@csrf_exempt\b|protect_from_forgery\s+with:\s+:null_session|\.csrf\(\)\s*\.disable\s*\(|protect_from_forgery\s*,\s*except:\s*[:=]\s*:all|waf\s+--csrf\s+off)`, ``, langSet("python", "javascript", "java", "csharp", "php", "ruby", "yaml", "config")),
		regexRule("unsafe_redirect", "Redirect target taken from request data", CategoryMisconfiguration, ConfidenceLow,
			"Redirect only to validated relative paths or an allow-list of destinations; reject external request-supplied URLs.",
			`(?i)(?:\bredirect\s*\(\s*(?:req|request)\.(?:query|params|args|form|body|GET|POST)|\.redirect\s*\(\s*(?:req|request)\.(?:query|params|body)|header\s*\(\s*["']location["']\s*,\s*(?:req|request)\.)`, ``, langSet("python", "javascript", "go", "java", "csharp", "php", "ruby")),
		regexRule("template_unescaped_output", "Unescaped template output", CategoryXSS, ConfidenceLow,
			"Keep template auto-escaping enabled; sanitize only with a vetted HTML sanitizer when raw markup is required.",
			`(?:\|\s*safe\b|\bMarkup\s*\(|\{!!|!!\}|<%-)`, ``, langSet("python", "javascript", "ruby", "php", "go", "java", "csharp")),
		regexRule("weak_hash_algorithm", "Weak hash algorithm", CategoryCrypto, ConfidenceMedium,
			"Use a strong hash for security purposes (bcrypt/Argon2/scrypt for passwords, SHA-256+ for integrity).",
			`(?i)(?:\b(?:md5|sha1)\s*\(|\bhashlib\.(?:md5|sha1)\b|\bcreatehash\s*\(\s*["'](?:md5|sha1)["']|\bgetinstance\s*\(\s*["'](?:md5|sha-?1)["']|\b(?:md5|sha1)\.new\s*\(|\bcrypto/(?:md5|sha1)\.(?:new|sum)\b|\bmessageDigest\.getInstance\s*\(\s*["'](?:md5|sha-?1)["']|\bMD5\s*\(|\bSHA1\s*\()`, ``, langSet("python", "javascript", "go", "java", "csharp", "php", "ruby")),
		regexRule("weak_tls_protocol", "Legacy TLS protocol version", CategoryCrypto, ConfidenceMedium,
			"Require TLS 1.2 or newer and disable SSLv3/TLS 1.0/1.1 in the client or server configuration.",
			`(?i)(?:\bssl\.PROTOCOL_(?:SSLv[23]|TLSv1(?:_[01])?)\b|\b(?:ssl|tls)_?version\s*[:=]\s*["']?(?:sslv[23]|tlsv1(?:[._][01])?|tls1(?:\.[01])?)["']?|\bmin(?:_protocol)?_?version\s*[:=]\s*["']?(?:sslv[23]|tlsv1(?:[._][01])?|tls1(?:\.[01])?)["']?|\bMinVersion\s*[:=]\s*(?:tls\.)?Version(?:SSL3|TLS10|TLS11)\b)`, ``, langSet("python", "javascript", "go", "java", "csharp", "php", "ruby", "config", "yaml")),
		regexRule("insecure_cipher_or_mode", "Weak cipher or ECB mode", CategoryCrypto, ConfidenceMedium,
			"Use an authenticated cipher (AES-GCM or ChaCha20-Poly1305) and a random nonce.",
			`(?i)(?:\b(?:des|3des|rc4|rc2|blowfish)\b|\b(?:aes/)?ecb\b|\bmode_ecb\b|["'](?:des|desede|rc4|aes/ecb/[a-z0-9]+)["']|\bdes\.newcipher\b|\brc4\.newcipher\b|\bcipher\.getinstance\s*\(\s*["'][^"']*/ecb/)`, ``, langSet("python", "javascript", "go", "java", "csharp", "php", "ruby")),
		regexRule("tls_verification_disabled", "TLS certificate verification disabled", CategoryMisconfiguration, ConfidenceHigh,
			"Re-enable certificate and hostname verification; configure a trusted CA bundle instead.",
			`(?i)(?:insecureskipverify\s*:\s*true|\bverify\s*=\s*false\b|\brejectunauthorized\s*:\s*false|\bnode_tls_reject_unauthorized\s*=\s*["']?0|curlopt_ssl_verifypeer\s*,\s*(?:0|false)|_create_unverified_context|\btrustallcerts\b|\bcert_none\b|\bcheck_hostname\s*=\s*false|\bverify\s*:\s*false\b)`, ``, langSet("python", "javascript", "go", "java", "csharp", "php", "ruby", "config", "yaml")),
		regexRule("jwt_verification_disabled", "JWT signature verification disabled", CategoryMisconfiguration, ConfidenceHigh,
			"Always verify the JWT signature with an expected, non-none algorithm and validate issuer, audience and expiry.",
			`(?i)(?:["']verify_signature["']\s*:\s*false|\balgorithms?\s*[:=]\s*\[?\s*["']none["']|\bskip.*jwt.*verify\b|\bverify.*signature\s*[:=]\s*false)`, ``, nil),
		regexRule("cors_wildcard", "Permissive wildcard CORS configuration", CategoryMisconfiguration, ConfidenceMedium,
			"Restrict allowed origins to an explicit allow-list; avoid reflecting arbitrary origins with credentials.",
			`(?i)(?:access-control-allow-origin["']?\s*[:=]\s*["']\*["']|access-control-allow-origin["']\s*,\s*["']\*["']|allow_origins\s*=\s*\[\s*["']\*["']\s*\]|origin\s*:\s*["']\*["']|alloworigins\s*:\s*\[\]string\{[^}]*"\*"|allow_origins\s*:\s*\[\s*["']\*["']\s*\]|cors_allow_all_origins\s*=\s*true|origins\s*:\s*\[?\s*["']\*["']\s*\]?)`, ``, langSet("python", "javascript", "go", "java", "csharp", "php", "ruby", "config", "yaml")),
		regexRule("debug_mode_enabled", "Debug mode enabled", CategoryMisconfiguration, ConfidenceLow,
			"Disable debug mode outside local development and ensure stack traces are not exposed.",
			`(?i)(?:app\.run\s*\([^)\n]*debug\s*=\s*true|\bdebug\s*=\s*true\b|\bdebug\s*:\s*true\b)`, ``, langSet("python", "javascript", "config", "yaml")),
		regexRule("unsafe_deserialization", "Unsafe deserialization API", CategoryDeserialization, ConfidenceMedium,
			"Do not deserialize untrusted data with native object serializers; use a safe data format and validate it.",
			`(?i)(?:\b(?:pickle|_pickle|cpickle)\.loads?\s*\(|\bmarshal\.loads?\s*\(|\byaml\.load\s*\(|\bjsonpickle\.decode\s*\(|\bunserialize\s*\(|\bobjectinputstream\s*\(|\bbinaryformatter\b|\bserialize\.unserialize\s*\()`, `(?i)(?:loader\s*=\s*yaml\.safe(?:loader|roundtriploader)?|safe_load\s*\()`, langSet("python", "javascript", "java", "csharp", "php", "ruby")),
		regexRule("dynamic_url_fetch", "Outbound request to a dynamic URL", CategorySSRF, ConfidenceLow,
			"Validate and allow-list destination hosts/schemes, block private and metadata addresses, and avoid following redirects blindly.",
			`(?i)\b(?:requests\.(?:get|post|put|delete|head|patch|request)|httpx\.(?:get|post|put|delete|head|patch|request)|axios(?:\.(?:get|post|put|delete|head|patch|request))?|urllib\.request\.urlopen|urlopen|http\.(?:get|post|getjson|newrequest)|fetch)\s*\(\s*(?:[a-z_$][a-z0-9_$.]*(?:\s*\+|\s*\)|\s*,)|f["'\x60][^"'\x60]*(?:\{|%)|\$\{|["'][^"'\n]*["']\s*\+|\x60[^\x60]*\$\{)`, ``, langSet("python", "javascript", "go", "ruby", "php")),
		regexRule("dynamic_file_path", "File API called with a dynamic path", CategoryFileAccess, ConfidenceLow,
			"Canonicalize and confine file paths to an allowed root; reject traversal sequences and untrusted absolute paths.",
			`(?i)\b(?:open|readfile(?:sync)?|sendfile|createreadstream|os\.open|ioutil\.readfile|os\.readfile|file_get_contents|fopen|file\.open)\s*\([^)\n]*(?:req(?:uest)?\.(?:query|params|body|headers)|r\.url\.query|request\.args|request\.form|params\[|\.\.\/|\$\{|\+\s*[a-z_$])`, ``, langSet("python", "javascript", "go", "java", "csharp", "php", "ruby")),
		regexRule("k8s_privileged_container", "Privileged container or host namespace", CategoryMisconfiguration, ConfidenceHigh,
			"Remove privileged mode and host namespaces; grant only the specific capabilities required.",
			`(?i)(?:^\s*privileged\s*:\s*true\b|^\s*hostnetwork\s*:\s*true\b|^\s*hostpid\s*:\s*true\b|^\s*hostipc\s*:\s*true\b|^\s*allowprivilegeescalation\s*:\s*true\b)`, ``, langSet("yaml", "dockerfile")),
		regexRule("container_runs_as_root", "Container explicitly runs as root", CategoryMisconfiguration, ConfidenceLow,
			"Run the container as a dedicated non-root user and set runAsNonRoot where supported.",
			`(?i)(?:^\s*user\s+(?:root|0|0:0)\s*$|^\s*runasuser\s*:\s*0\b|^\s*runasnonroot\s*:\s*false\b)`, ``, langSet("dockerfile", "yaml")),
		regexRule("docker_add_remote_url", "Dockerfile adds a remote URL", CategoryMisconfiguration, ConfidenceMedium,
			"Download with a checksum-verified step and copy only trusted local artifacts into the image.",
			`(?i)^\s*ADD\s+https?://`, ``, langSet("dockerfile")),
		regexRule("public_ingress_rule", "Unrestricted public network ingress rule", CategoryMisconfiguration, ConfidenceMedium,
			"Restrict ingress CIDRs to explicitly required addresses and document intentional public exposure.",
			`(?i)(?:\b(?:cidr_blocks|ip_range|source_ranges|source_address_prefix)\s*=\s*\[?\s*["'](?:0\.0\.0\.0/0|::/0|\*)["']|\b0\.0\.0\.0/0\b[^\n]{0,60}\b(?:ingress|allow|firewall|sg))`, ``, langSet("terraform", "config", "yaml")),
		regexRule("public_storage_acl", "Public or anonymous object-storage access", CategoryMisconfiguration, ConfidenceMedium,
			"Block public access at the bucket/account level and grant least-privilege identities instead of AllUsers or public ACLs.",
			`(?i)(?:\bacl\s*=\s*["'](?:public-read|public-read-write|allusers)["']|\ballusers\b[^\n]{0,80}roles/storage\.objectviewer|["']principal["']\s*:\s*["']\*["']\s*,\s*["']effect["']\s*:\s*["']allow["'])`, ``, langSet("terraform", "config", "yaml")),
		regexRule("k8s_host_path_mount", "Kubernetes hostPath volume mount", CategoryMisconfiguration, ConfidenceMedium,
			"Mount host paths only when strictly required and read-only; prefer namespaced volumes with narrow paths and pod security admission.",
			`(?i)^\s*hostpath\s*:\s*(?:\{\s*)?$|^\s*hostpath\s*:\s*\{`, ``, langSet("yaml")),
		regexRule("remote_script_pipe", "Remote script piped to a shell", CategoryMisconfiguration, ConfidenceMedium,
			"Download, verify checksums/signatures and inspect scripts before executing them.",
			`(?i)(?:curl\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|k|da)?sh\b|wget\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|k|da)?sh\b)`, ``, langSet("shell", "dockerfile")),
	}
	return rules
}

func regexRule(id, title, category, confidence, recommendation, pattern, excludePattern string, languages map[string]bool) rule {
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
		languages: languages,
		match: func(line string) bool {
			if exclude != nil && exclude.MatchString(line) {
				return false
			}
			return matcher.MatchString(line)
		},
		redactExcerpt: category == CategorySecrets,
	}
}

func langSet(langs ...string) map[string]bool {
	m := make(map[string]bool, len(langs))
	for _, l := range langs {
		m[l] = true
	}
	return m
}

// Same-file taint-lite helpers.

type taintSink struct {
	id         string
	title      string
	category   string
	confidence string
	recommend  string
	pattern    *regexp.Regexp
	languages  map[string]bool
}

func buildTaintRules() []taintSink {
	return []taintSink{
		{"tainted_command_execution", "Request-controlled value reaches a command sink", CategoryInjection, ConfidenceMedium,
			"Use argument-array process APIs with allow-listed programs; never pass request data through a shell.",
			regexp.MustCompile(`(?i)(?:\bos\.system\s*\(|\bsubprocess\.(?:run|call|popen|check_output|check_call)\s*\(|\bexec\.command(?:context)?\s*\(|\bchild_process\.exec(?:sync)?\s*\(|\bexecsync\s*\(|\bruntime\.getruntime\(\)\.exec\s*\(|\bprocessbuilder\s*\(|\bprocess\.start\s*\(|\b(?:shell_exec|passthru|system|exec)\s*\()`), langSet("python", "javascript", "go", "java", "php", "ruby", "csharp")},
		{"tainted_sql_query", "Request-controlled value reaches a SQL query", CategoryInjection, ConfidenceMedium,
			"Bind request data as query parameters instead of interpolating it into SQL.",
			regexp.MustCompile(`(?i)(?:\.(?:query|execute|exec|raw|prepare|createquery|createNativeQuery)\s*\(|\bdb\.(?:Query|Exec|QueryRow|Raw)\s*\(|\bcursor\.execute\s*\()`), langSet("python", "javascript", "go", "java", "php", "ruby", "csharp")},
		{"tainted_html_sink", "Request-controlled value reaches an HTML sink", CategoryXSS, ConfidenceMedium,
			"Render request data as text or through contextual auto-escaping; sanitize trusted markup with a vetted library.",
			regexp.MustCompile(`(?i)(?:\.(?:innerhtml|outerhtml)\s*=|\bdocument\.write\s*\(|\.insertadjacenthtml\s*\(|dangerouslysetinnerhtml|render_template_string\s*\(|\|\s*safe\b)`), langSet("python", "javascript", "java", "php", "ruby", "go", "csharp")},
		{"tainted_file_path", "Request-controlled value reaches a file path", CategoryFileAccess, ConfidenceMedium,
			"Map request values to server-side identifiers or canonicalize and confine paths beneath an allowed root.",
			regexp.MustCompile(`(?i)(?:\bopen\s*\(|\bos\.(?:open|readfile|openfile)\s*\(|\bioutil\.readfile\s*\(|\breadfile(?:sync)?\s*\(|\bfile_get_contents\s*\(|\bfopen\s*\(|\bcreatereadstream\s*\(|\bfiles?\.(?:read|open)|\bnew\s+file\s*\()`), langSet("python", "javascript", "go", "java", "php", "ruby", "csharp")},
		{"tainted_http_request", "Request-controlled value reaches an outbound request URL", CategorySSRF, ConfidenceMedium,
			"Allow-list destinations and block private/link-local/metadata addresses before issuing the request.",
			regexp.MustCompile(`(?i)(?:\b(?:requests|httpx)\.(?:get|post|put|delete|head|patch|request)\s*\(|\baxios(?:\.\w+)?\s*\(|\bfetch\s*\(|\bhttp\.(?:get|post|newrequest)\s*\(|\burlopen\s*\(|\bhttpclient\.(?:get|post|send)\s*\()`), langSet("python", "javascript", "go", "java", "csharp", "php", "ruby")},
	}
}

type taintSource struct {
	kind    string
	line    int
	excerpt string
}

type sourceMatcher struct {
	kind string
	re   *regexp.Regexp
}

var (
	sourcePatterns = map[string][]sourceMatcher{
		"python": {
			{kind: "request_data", re: regexp.MustCompile(`(?i)\brequest\.(?:args|form|values|json|data|headers|cookies|files|get_json)\b`)},
			{kind: "untrusted_input", re: regexp.MustCompile(`\binput\s*\(|\bsys\.argv\b`)},
		},
		"javascript": {
			{kind: "request_data", re: regexp.MustCompile(`(?i)\b(?:req|request)\.(?:query|body|params|headers|cookies)\b`)},
			{kind: "untrusted_input", re: regexp.MustCompile(`(?i)\b(?:document|window)\.location\b|\blocation\.(?:search|hash|href)\b|\bURLSearchParams\b|\bprocess\.argv\b`)},
		},
		"go": {
			{kind: "request_data", re: regexp.MustCompile(`\br\.(?:URL\.(?:Query|RawQuery|Path)|FormValue|PostFormValue|Header\.Get)\b|\bc\.(?:Query|Param|PostForm|GetHeader)\b`)},
			{kind: "untrusted_input", re: regexp.MustCompile(`\bos\.Args\b|\bflag\.Arg\b`)},
		},
		"java": {
			{kind: "request_data", re: regexp.MustCompile(`(?i)\brequest\.(?:getParameter|getParameterValues|getHeader|getQueryString|getInputStream|getReader)\b`)},
		},
		"csharp": {
			{kind: "request_data", re: regexp.MustCompile(`(?i)\brequest\.(?:query|form|headers|cookies|querystring)\b`)},
		},
		"php": {
			{kind: "request_data", re: regexp.MustCompile(`\$_GET\b|\$_POST\b|\$_REQUEST\b|\$_COOKIE\b`)},
			{kind: "request_data", re: regexp.MustCompile(`(?i)\bfile_get_contents\s*\(\s*['"]php://input['"]`)},
		},
		"ruby": {
			{kind: "request_data", re: regexp.MustCompile(`(?i)\bparams\s*\[|\brequest\.(?:query_parameters|request_parameters|parameters)\b`)},
		},
	}

	reAssignment = regexp.MustCompile(`^\s*(?:(?:const|let|var|final)\s+)?([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::=|=)\s*(.+?)\s*;?\s*$`)
	// reGoVarAssignment handles Go's `var name Type = value` declaration, where
	// the variable name precedes the type (unlike Java/C# declarations).
	reGoVarAssignment = regexp.MustCompile(`^\s*var\s+([A-Za-z_$][A-Za-z0-9_$]*)\s+[A-Za-z_$][A-Za-z0-9_$.\[\]*]*\s*=\s*(.+?)\s*;?\s*$`)
	// reTypedAssignment handles statically typed declarations (Java, C#) where
	// the declared type precedes the variable name.
	reTypedAssignment = regexp.MustCompile(`^\s*(?:(?:final|const|let|var|static|private|public|protected|volatile)\s+)*[A-Za-z_$][A-Za-z0-9_$.<>\[\],?]*\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::=|=)\s*(.+?)\s*;?\s*$`)
	reForbiddenIdent  = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*$`)
	reSanitizer       = regexp.MustCompile(`(?i)\b(?:int|float|bool|strconv\.(?:atoi|parseint|parsebool)|parseint|parsefloat|number|boolean|escape|escapestring|sanitize|html\.escape|html/template|url\.queryescape|filepath\.base|path\.base|basename)\s*\(`)
)

func parseAssignment(line string) (name, rhs string, parsed bool) {
	for _, re := range []*regexp.Regexp{reGoVarAssignment, reAssignment, reTypedAssignment} {
		m := re.FindStringSubmatch(line)
		if len(m) < 3 {
			continue
		}
		name, rhs = m[1], m[2]
		if strings.HasPrefix(strings.TrimSpace(rhs), "=") {
			continue // comparison (`==`), not an assignment
		}
		if !reForbiddenIdent.MatchString(name) || isReservedWord(name) {
			continue
		}
		return name, rhs, true
	}
	return "", "", false
}

func lineHasAnyVar(line string, tainted map[string]taintSource) (string, taintSource, bool) {
	if len(tainted) == 0 {
		return "", taintSource{}, false
	}
	// Deterministic order.
	names := make([]string, 0, len(tainted))
	for name := range tainted {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if containsIdent(line, name) {
			return name, tainted[name], true
		}
	}
	return "", taintSource{}, false
}

func containsIdent(s, ident string) bool {
	if ident == "" {
		return false
	}
	for i := 0; i < len(s); {
		idx := strings.Index(s[i:], ident)
		if idx < 0 {
			return false
		}
		start := i + idx
		end := start + len(ident)
		leftOK := start == 0 || !isIdentByte(s[start-1])
		rightOK := end == len(s) || !isIdentByte(s[end])
		if leftOK && rightOK {
			return true
		}
		i = start + 1
	}
	return false
}

func isIdentByte(b byte) bool {
	return b == '_' || b == '$' || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

// Public API.

// Analyze scans supplied in-memory files. Paths are normalized for display;
// no file system or network access occurs. Inputs beyond the package bounds are
// truncated and reported.
func Analyze(in Input) Result {
	result := Result{
		Summary: Summary{
			ByCategory:   map[string]int{},
			ByConfidence: map[string]int{},
			ByLanguage:   map[string]int{},
			SkipReasons:  map[string]int{},
		},
		Files:        []FileSummary{},
		Findings:     []Finding{},
		RuleCatalog:  []RuleInfo{},
		SkippedFiles: []SkippedFile{},
	}
	analyzer := &scanAnalyzer{result: &result, seen: map[string]bool{}, matched: map[string]RuleInfo{}}
	for _, f := range in.Files {
		if len(analyzer.files) >= MaxFiles {
			analyzer.result.Truncated = true
			analyzer.markSkip("<scan>", SkipCaps)
			continue
		}
		analyzer.analyzeFile(f.Path, f.Content, true)
	}
	analyzer.finish()
	return result
}

// ScanPath scans a single file or a directory tree rooted at root. Symlinks
// inside a tree are skipped and never followed; excluded directories are
// skipped. Root must exist and be readable.
func ScanPath(root string, opts Options) (Result, error) {
	maxFiles := bounded(opts.MaxFiles, MaxFiles, 1, MaxFiles)
	maxFileBytes := bounded(opts.MaxFileBytes, MaxFileBytes, 1024, MaxFileBytes)
	maxTotal := opts.MaxTotalBytes
	if maxTotal <= 0 || maxTotal > MaxTotalBytes {
		maxTotal = MaxTotalBytes
	}
	maxFindings := bounded(opts.MaxFindings, MaxFindings, 1, MaxFindings)

	result := Result{
		Summary: Summary{
			ByCategory:   map[string]int{},
			ByConfidence: map[string]int{},
			ByLanguage:   map[string]int{},
			SkipReasons:  map[string]int{},
		},
		Files:        []FileSummary{},
		Findings:     []Finding{},
		RuleCatalog:  []RuleInfo{},
		SkippedFiles: []SkippedFile{},
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return result, fmt.Errorf("resolve scan path: %w", err)
	}
	info, err := os.Lstat(absRoot)
	if err != nil {
		return result, fmt.Errorf("stat scan path: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return result, fmt.Errorf("scan path is a symlink")
	}
	analyzer := &scanAnalyzer{
		result:       &result,
		seen:         map[string]bool{},
		matched:      map[string]RuleInfo{},
		maxFiles:     maxFiles,
		maxFileBytes: maxFileBytes,
		maxTotal:     maxTotal,
		maxFindings:  maxFindings,
	}

	if !info.IsDir() {
		if !info.Mode().IsRegular() {
			analyzer.markSkip(filepath.Base(absRoot), SkipUnsupported)
			analyzer.finish()
			return result, nil
		}
		if languageForPath(absRoot) == "" {
			analyzer.markSkip(filepath.Base(absRoot), SkipUnsupported)
			analyzer.finish()
			return result, nil
		}
		if info.Size() > int64(analyzer.effectiveMaxFileBytes()) {
			analyzer.markSkip(filepath.Base(absRoot), SkipTooLarge)
			analyzer.result.Truncated = true
			analyzer.finish()
			return result, nil
		}
		if info.Size() > analyzer.effectiveMaxTotal() {
			analyzer.markSkip(filepath.Base(absRoot), SkipCaps)
			analyzer.result.Truncated = true
			analyzer.finish()
			return result, nil
		}
		data, readErr := os.ReadFile(absRoot)
		if readErr != nil {
			analyzer.markSkip(filepath.Base(absRoot), SkipUnreadable)
			analyzer.finish()
			return result, nil
		}
		if isBinary(data) {
			analyzer.markSkip(filepath.Base(absRoot), SkipBinary)
			analyzer.finish()
			return result, nil
		}
		analyzer.totalRead += int64(len(data))
		analyzer.analyzeFile(filepath.Base(absRoot), string(data), true)
		analyzer.finish()
		return result, nil
	}

	err = filepath.WalkDir(absRoot, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			rel := relSlash(absRoot, p)
			if rel == "" {
				rel = filepath.Base(p)
			}
			analyzer.markSkip(rel, SkipUnreadable)
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if p == absRoot {
			return nil
		}
		rel := relSlash(absRoot, p)
		if d.Type()&os.ModeSymlink != 0 {
			analyzer.markSkip(rel, SkipSymlink)
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if excludedDir(d.Name()) {
				analyzer.markSkip(rel, SkipExcludedDir)
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			analyzer.markSkip(rel, SkipUnsupported)
			return nil
		}
		if len(analyzer.files) >= analyzer.effectiveMaxFiles() {
			analyzer.result.Truncated = true
			analyzer.result.FilesTruncated = true
			analyzer.markSkip(rel, SkipCaps)
			return filepath.SkipAll
		}
		if languageForPath(d.Name()) == "" {
			analyzer.markSkip(rel, SkipUnsupported)
			return nil
		}
		info, statErr := d.Info()
		if statErr != nil {
			analyzer.markSkip(rel, SkipUnreadable)
			return nil
		}
		if info.Size() > int64(analyzer.effectiveMaxFileBytes()) {
			analyzer.markSkip(rel, SkipTooLarge)
			analyzer.result.Truncated = true
			return nil
		}
		if analyzer.totalRead+info.Size() > analyzer.effectiveMaxTotal() {
			analyzer.result.Truncated = true
			analyzer.markSkip(rel, SkipCaps)
			return filepath.SkipAll
		}
		data, readErr := os.ReadFile(p)
		if readErr != nil {
			analyzer.markSkip(rel, SkipUnreadable)
			return nil
		}
		if isBinary(data) {
			analyzer.markSkip(rel, SkipBinary)
			return nil
		}
		analyzer.totalRead += int64(len(data))
		analyzer.analyzeFile(rel, string(data), true)
		return nil
	})
	if err != nil {
		return result, fmt.Errorf("walk scan path: %w", err)
	}
	analyzer.finish()
	return result, nil
}

// ValidateRoot resolves and validates a configured scan root. The root must be
// an existing directory, not a symlink and not a filesystem root, so a tool
// configuration can never turn into an unbounded whole-disk read.
func ValidateRoot(root string) (string, error) {
	trimmed := strings.TrimSpace(root)
	if trimmed == "" {
		return "", fmt.Errorf("scan root is empty")
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return "", fmt.Errorf("resolve scan root: %w", err)
	}
	abs = filepath.Clean(abs)
	if isFilesystemRoot(abs) {
		return "", fmt.Errorf("scan root must not be the filesystem root")
	}
	info, err := os.Lstat(abs)
	if err != nil {
		return "", fmt.Errorf("stat scan root: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("scan root is a symlink")
	}
	if !info.IsDir() {
		return "", fmt.Errorf("scan root is not a directory")
	}
	return abs, nil
}

func isFilesystemRoot(abs string) bool {
	vol := filepath.VolumeName(abs)
	rest := strings.TrimPrefix(abs, vol)
	return rest == "" || rest == string(filepath.Separator)
}

// ScanUnder scans requested (relative to root) while confining resolution to
// root. It rejects absolute paths, traversal outside root and symlinks at any
// processed component. Empty requested scans the entire root. Result paths are
// always reported relative to root, never as absolute paths.
func ScanUnder(root, requested string, opts Options) (Result, error) {
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return Result{}, fmt.Errorf("resolve root: %w", err)
	}
	requested = strings.TrimSpace(requested)
	if requested == "" {
		requested = "."
	}
	if filepath.IsAbs(requested) {
		return Result{}, fmt.Errorf("requested path must be relative to the configured scan root")
	}
	clean := filepath.Clean(filepath.FromSlash(strings.ReplaceAll(requested, "\\", "/")))
	if clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return Result{}, fmt.Errorf("requested path escapes the configured scan root")
	}
	target := filepath.Join(rootAbs, clean)
	// Refuse symlinks at the target or any component beneath root so a
	// symlinked directory cannot redirect the scan outside the configured
	// root. Components of root itself are trusted configuration.
	var targetInfo os.FileInfo
	cur := rootAbs
	if clean != "." {
		for _, part := range strings.Split(filepath.ToSlash(clean), "/") {
			if part == "" || part == "." {
				continue
			}
			cur = filepath.Join(cur, filepath.FromSlash(part))
			info, err := os.Lstat(cur)
			if err != nil {
				return Result{}, fmt.Errorf("stat requested path: %w", err)
			}
			if info.Mode()&os.ModeSymlink != 0 {
				return Result{}, fmt.Errorf("requested path traverses or names a symlink")
			}
			if info.IsDir() && excludedDir(part) {
				return Result{}, fmt.Errorf("requested path names an excluded directory")
			}
			targetInfo = info
		}
	} else {
		info, err := os.Lstat(target)
		if err != nil {
			return Result{}, fmt.Errorf("stat requested path: %w", err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return Result{}, fmt.Errorf("requested path is a symlink")
		}
		targetInfo = info
	}
	res, err := ScanPath(target, opts)
	if err != nil {
		return Result{}, err
	}
	if clean != "." && targetInfo != nil {
		prefix := normalizePath(filepath.ToSlash(clean))
		rebased := map[string]string{}
		rebase := func(p string) string {
			if next, ok := rebased[p]; ok {
				return next
			}
			var next string
			if targetInfo.IsDir() {
				if p == "<unknown>" || p == "<scan>" {
					next = p
				} else {
					next = normalizePath(prefix + "/" + p)
				}
			} else {
				next = prefix
			}
			rebased[p] = next
			return next
		}
		for i := range res.Files {
			res.Files[i].Path = rebase(res.Files[i].Path)
		}
		for i := range res.Findings {
			res.Findings[i].Path = rebase(res.Findings[i].Path)
		}
		for i := range res.SkippedFiles {
			res.SkippedFiles[i].Path = rebase(res.SkippedFiles[i].Path)
		}
		sort.Slice(res.Files, func(i, j int) bool { return res.Files[i].Path < res.Files[j].Path })
		sort.Slice(res.Findings, func(i, j int) bool {
			fi, fj := res.Findings[i], res.Findings[j]
			if fi.Path != fj.Path {
				return fi.Path < fj.Path
			}
			if fi.Line != fj.Line {
				return fi.Line < fj.Line
			}
			if fi.RuleID != fj.RuleID {
				return fi.RuleID < fj.RuleID
			}
			return fi.Category < fj.Category
		})
		sort.Slice(res.SkippedFiles, func(i, j int) bool {
			if res.SkippedFiles[i].Path != res.SkippedFiles[j].Path {
				return res.SkippedFiles[i].Path < res.SkippedFiles[j].Path
			}
			return res.SkippedFiles[i].Reason < res.SkippedFiles[j].Reason
		})
	}
	return res, nil
}

// Input contains caller-supplied files for in-memory analysis.
type Input struct {
	Files []File
}

// File is one source file supplied to Analyze.
type File struct {
	Path    string
	Content string
}

type scanAnalyzer struct {
	result       *Result
	files        []FileSummary
	fileIndex    map[string]*FileSummary
	seen         map[string]bool
	matched      map[string]RuleInfo
	maxFiles     int
	maxFileBytes int
	maxTotal     int64
	maxFindings  int
	totalRead    int64
}

func (a *scanAnalyzer) effectiveMaxFiles() int {
	if a.maxFiles > 0 {
		return a.maxFiles
	}
	return MaxFiles
}

func (a *scanAnalyzer) effectiveMaxFileBytes() int {
	if a.maxFileBytes > 0 {
		return a.maxFileBytes
	}
	return MaxFileBytes
}

func (a *scanAnalyzer) effectiveMaxTotal() int64 {
	if a.maxTotal > 0 {
		return a.maxTotal
	}
	return MaxTotalBytes
}

func (a *scanAnalyzer) effectiveMaxFindings() int {
	if a.maxFindings > 0 {
		return a.maxFindings
	}
	return MaxFindings
}

func (a *scanAnalyzer) markSkip(p, reason string) {
	a.result.Summary.FilesSkipped++
	a.result.Summary.SkipReasons[reason]++
	if len(a.result.SkippedFiles) < 100 {
		a.result.SkippedFiles = append(a.result.SkippedFiles, SkippedFile{Path: p, Reason: reason})
	}
}

func (a *scanAnalyzer) analyzeFile(rawPath, content string, countSkip bool) {
	p := normalizePath(rawPath)
	lang := languageForPath(p)
	if lang == "" {
		if countSkip {
			a.markSkip(p, SkipUnsupported)
		}
		return
	}
	if len(a.files) >= a.effectiveMaxFiles() {
		a.result.Truncated = true
		a.result.FilesTruncated = true
		a.markSkip(p, SkipCaps)
		return
	}
	rawBytes := len(content)
	if rawBytes > a.effectiveMaxFileBytes() {
		content = truncateUTF8(content, a.effectiveMaxFileBytes())
		a.result.Truncated = true
		a.result.FilesTruncated = true
	}
	if isBinary([]byte(content)) {
		if countSkip {
			a.markSkip(p, SkipBinary)
		}
		return
	}
	text := strings.ToValidUTF8(content, "\uFFFD")
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	lines := strings.Split(text, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}

	summary := FileSummary{Path: p, Language: lang, Lines: len(lines), Bytes: rawBytes}
	a.result.Summary.FilesScanned++
	a.result.Summary.BytesScanned += int64(rawBytes)
	a.result.Summary.ByLanguage[lang]++

	tainted := map[string]taintSource{}
	lineCats := map[int]map[string]bool{}

	for idx, rawLine := range lines {
		lineNo := idx + 1
		line := rawLine
		if len(line) > MaxLineBytes {
			line = truncateUTF8(line, MaxLineBytes)
			a.result.Truncated = true
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || isCommentLine(trimmed, lang) {
			continue
		}

		// Sink check runs before assignment update: a sink on the RHS of an
		// assignment still uses variables tainted on previous lines.
		sinkMatches := a.matchTaintSinks(line, lang, tainted)
		if len(sinkMatches) > 0 {
			if lineCats[lineNo] == nil {
				lineCats[lineNo] = map[string]bool{}
			}
			for _, sm := range sinkMatches {
				if lineCats[lineNo][sm.sink.category] {
					continue
				}
			}
		}

		// Direct line rules.
		for _, r := range directRules {
			if r.languages != nil && !r.languages[lang] {
				continue
			}
			if !r.match(line) {
				continue
			}
			key := p + "\x00" + strconv.Itoa(lineNo) + "\x00" + r.info.ID
			if a.seen[key] {
				continue
			}
			if len(a.result.Findings) >= a.effectiveMaxFindings() {
				a.result.Truncated = true
				break
			}
			a.seen[key] = true
			finding := Finding{
				RuleID:     r.info.ID,
				Title:      r.info.Title,
				Category:   r.info.Category,
				Confidence: r.info.Confidence,
				Path:       p,
				Line:       lineNo,
				Language:   lang,
			}
			if !r.redactExcerpt {
				finding.Excerpt = sanitizeExcerpt(line)
			}
			// Attach taint-lite source metadata when the same line is also a
			// taint sink in the same category.
			for _, sm := range sinkMatches {
				if sm.sink.category == r.info.Category {
					if finding.Source == nil {
						finding.Source = &SourceRef{Line: sm.source.line, Kind: sm.source.kind, Excerpt: sm.source.excerpt}
					}
					break
				}
			}
			a.result.Findings = append(a.result.Findings, finding)
			summary.Leads++
			a.matched[r.info.ID] = r.info
			if lineCats[lineNo] == nil {
				lineCats[lineNo] = map[string]bool{}
			}
			lineCats[lineNo][r.info.Category] = true
		}

		// Taint-only findings where no direct rule covered the category.
		for _, sm := range sinkMatches {
			if lineCats[lineNo][sm.sink.category] {
				continue
			}
			key := p + "\x00" + strconv.Itoa(lineNo) + "\x00" + sm.sink.id
			if a.seen[key] {
				continue
			}
			if len(a.result.Findings) >= a.effectiveMaxFindings() {
				a.result.Truncated = true
				break
			}
			a.seen[key] = true
			info := RuleInfo{
				ID:             sm.sink.id,
				Title:          sm.sink.title,
				Category:       sm.sink.category,
				Confidence:     sm.sink.confidence,
				Recommendation: sm.sink.recommend,
			}
			a.result.Findings = append(a.result.Findings, Finding{
				RuleID:     info.ID,
				Title:      info.Title,
				Category:   info.Category,
				Confidence: info.Confidence,
				Path:       p,
				Line:       lineNo,
				Language:   lang,
				Excerpt:    sanitizeExcerpt(line),
				Source: &SourceRef{
					Line:    sm.source.line,
					Kind:    sm.source.kind,
					Excerpt: sm.source.excerpt,
				},
			})
			summary.Leads++
			a.matched[info.ID] = info
			lineCats[lineNo][info.Category] = true
		}

		// Update same-file taint state after matching this line.
		a.updateTaint(line, lang, tainted, lineNo)
	}

	a.files = append(a.files, summary)
	if a.fileIndex == nil {
		a.fileIndex = map[string]*FileSummary{}
	}
	// Store back into result only at finish; keep per-file count in a slice.
	// Since summary is a value, keep it in a side slice indexed by position.
	a.result.Files = append(a.result.Files, summary)
}

func (a *scanAnalyzer) matchTaintSinks(line, lang string, tainted map[string]taintSource) []struct {
	sink   taintSink
	source taintSource
} {
	var out []struct {
		sink   taintSink
		source taintSource
	}
	if len(tainted) == 0 {
		return out
	}
	for _, sink := range taintRules {
		if sink.languages != nil && !sink.languages[lang] {
			continue
		}
		if !sink.pattern.MatchString(line) {
			continue
		}
		if _, src, ok := lineHasAnyVar(line, tainted); ok {
			out = append(out, struct {
				sink   taintSink
				source taintSource
			}{sink: sink, source: src})
		}
	}
	return out
}

func (a *scanAnalyzer) updateTaint(line, lang string, tainted map[string]taintSource, lineNo int) {
	if len(sourcePatterns[lang]) == 0 {
		return
	}
	name, rhs, ok := parseAssignment(line)
	if !ok {
		return
	}
	// A recognizable sanitizer or type conversion on the RHS clears any taint
	// the expression carried: the value stored is the sanitized form, not the
	// raw request data.
	if reSanitizer.MatchString(rhs) {
		delete(tainted, name)
		return
	}
	// Propagate existing taint when the RHS references a tainted variable.
	if _, src, ok := lineHasAnyVar(rhs, tainted); ok {
		if len(tainted) < MaxTaintedVars || tainted[name].kind != "" {
			tainted[name] = taintSource{kind: src.kind, line: src.line, excerpt: src.excerpt}
		}
		return
	}
	// New request-data source.
	for _, matcher := range sourcePatterns[lang] {
		if matcher.re.MatchString(rhs) {
			if len(tainted) < MaxTaintedVars || tainted[name].kind != "" {
				tainted[name] = taintSource{kind: matcher.kind, line: lineNo, excerpt: sanitizeExcerpt(line)}
			}
			return
		}
	}
	// Reassignment to a non-tainted expression clears the variable.
	delete(tainted, name)
}

func (a *scanAnalyzer) finish() {
	sort.Slice(a.result.Files, func(i, j int) bool { return a.result.Files[i].Path < a.result.Files[j].Path })
	sort.Slice(a.result.Findings, func(i, j int) bool {
		fi, fj := a.result.Findings[i], a.result.Findings[j]
		if fi.Path != fj.Path {
			return fi.Path < fj.Path
		}
		if fi.Line != fj.Line {
			return fi.Line < fj.Line
		}
		if fi.RuleID != fj.RuleID {
			return fi.RuleID < fj.RuleID
		}
		return fi.Category < fj.Category
	})
	sort.Slice(a.result.SkippedFiles, func(i, j int) bool {
		if a.result.SkippedFiles[i].Path != a.result.SkippedFiles[j].Path {
			return a.result.SkippedFiles[i].Path < a.result.SkippedFiles[j].Path
		}
		return a.result.SkippedFiles[i].Reason < a.result.SkippedFiles[j].Reason
	})

	// Recompute per-file lead counts and summary counts from the final set.
	leadsPerFile := map[string]int{}
	for _, f := range a.result.Findings {
		leadsPerFile[f.Path]++
		a.result.Summary.ByCategory[f.Category]++
		a.result.Summary.ByConfidence[f.Confidence]++
	}
	for i := range a.result.Files {
		a.result.Files[i].Leads = leadsPerFile[a.result.Files[i].Path]
	}
	a.result.Summary.Leads = len(a.result.Findings)

	catalog := make([]RuleInfo, 0, len(a.matched))
	for _, info := range a.matched {
		catalog = append(catalog, info)
	}
	sort.Slice(catalog, func(i, j int) bool { return catalog[i].ID < catalog[j].ID })
	a.result.RuleCatalog = catalog
}

// Helpers.

func bounded(v, def, lo, hi int) int {
	if v <= 0 {
		return def
	}
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func relSlash(root, p string) string {
	rel, err := filepath.Rel(root, p)
	if err != nil {
		return filepath.ToSlash(p)
	}
	return normalizePath(rel)
}

func normalizePath(p string) string {
	p = strings.ReplaceAll(strings.TrimSpace(p), "\\", "/")
	p = strings.TrimPrefix(p, "./")
	if p == "" {
		return "<unknown>"
	}
	clean := path.Clean(p)
	if clean == "." || clean == "" {
		return "<unknown>"
	}
	var b strings.Builder
	for _, r := range clean {
		if unicode.IsControl(r) {
			continue
		}
		b.WriteRune(r)
	}
	out := b.String()
	if len(out) > 512 {
		out = truncateUTF8(out, 512)
	}
	return out
}

var excludedDirs = map[string]bool{
	".git": true, ".hg": true, ".svn": true, ".idea": true, ".vscode": true,
	"node_modules": true, "vendor": true, "third_party": true, "dist": true,
	"build": true, "target": true, "coverage": true, "testdata": true,
	"__pycache__": true, ".venv": true, "venv": true, "bin": true, "obj": true,
	".next": true, ".nuxt": true, ".cache": true,
	// Operator credential stores are never scanned; a repository scan must
	// not turn into a credential-reading tool.
	".ssh": true, ".aws": true, ".gnupg": true, ".kube": true, ".azure": true, ".docker": true,
}

func excludedDir(name string) bool {
	return excludedDirs[strings.ToLower(name)]
}

func languageForPath(p string) string {
	base := strings.ToLower(path.Base(strings.ReplaceAll(p, "\\", "/")))
	if base == "dockerfile" || strings.HasSuffix(base, ".dockerfile") || strings.HasPrefix(base, "dockerfile.") {
		return "dockerfile"
	}
	ext := strings.ToLower(path.Ext(base))
	switch ext {
	case ".py", ".pyw":
		return "python"
	case ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs":
		return "javascript"
	case ".go":
		return "go"
	case ".java", ".kt", ".kts":
		return "java"
	case ".cs":
		return "csharp"
	case ".php":
		return "php"
	case ".rb":
		return "ruby"
	case ".sh", ".bash", ".zsh", ".ksh":
		return "shell"
	case ".yaml", ".yml":
		return "yaml"
	case ".tf", ".tfvars", ".hcl":
		return "terraform"
	case ".toml", ".ini", ".conf", ".cfg", ".properties", ".env", ".json":
		return "config"
	default:
		if base == ".env" || strings.HasPrefix(base, ".env.") || base == "requirements.txt" {
			return "config"
		}
		return ""
	}
}

func isBinary(data []byte) bool {
	n := len(data)
	if n > 8192 {
		n = 8192
	}
	for i := 0; i < n; i++ {
		if data[i] == 0 {
			return true
		}
	}
	return false
}

func isCommentLine(trimmed, lang string) bool {
	switch lang {
	case "python", "ruby", "shell", "yaml", "terraform", "config":
		return strings.HasPrefix(trimmed, "#")
	case "dockerfile":
		return strings.HasPrefix(trimmed, "#")
	}
	return strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "/*") || strings.HasPrefix(trimmed, "*")
}

func isReservedWord(name string) bool {
	switch name {
	case "if", "for", "while", "switch", "return", "new", "delete", "typeof", "const", "let", "var", "func", "function", "class", "package", "import", "from":
		return true
	}
	return false
}

// Secret and excerpt redaction helpers (shared shapes with code review).

var (
	reGenericSecret        = regexp.MustCompile(`(?i)(?:\b|["'])([A-Za-z_][A-Za-z0-9_-]{0,48})["']?\s*[:=]\s*["']([^"'\r\n]{8,256})["']`)
	reUnquotedSecretAssign = regexp.MustCompile(`(?i)(?:^|[\s;])(?:export\s+)?([A-Za-z_][A-Za-z0-9_-]{0,48})\s*[:=]\s*([^\s#'"]{8,256})`)
	reSecretMaskKey        = regexp.MustCompile(`(?i)((?:password|passwd|secret|token|api[_-]?key|access[_-]?key|authorization|cookie)["']?\s*[:=]\s*["']?)([^"'\s,;&]+)`)
	reAuthSchemeMask       = regexp.MustCompile(`(?i)(\b(?:authorization|proxy-authorization)["']?\s*[:=]\s*["']?(?:bearer|basic|token)\s+)([A-Za-z0-9._~+/=-]{8,})`)
	reSecretMaskURL        = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@`)
	reKnownTokenMask       = regexp.MustCompile(`\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b|\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b|\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
)

func matchGenericSecret(line string) bool {
	for _, match := range reGenericSecret.FindAllStringSubmatch(line, 8) {
		if len(match) < 3 {
			continue
		}
		if looksLikeSecretKey(match[1]) && !isPlaceholderSecretValue(match[2]) {
			return true
		}
	}
	// Unquoted assignments only count when the value runs to end-of-token. A
	// value that stops at a quote is the prefix of a quoted expression such as
	// `os.environ.get("...")` or `config["..."]`, not a literal secret.
	idx := reUnquotedSecretAssign.FindAllStringSubmatchIndex(line, 8)
	for _, loc := range idx {
		if len(loc) < 6 {
			continue
		}
		key := line[loc[2]:loc[3]]
		value := line[loc[4]:loc[5]]
		if loc[5] < len(line) && (line[loc[5]] == '"' || line[loc[5]] == '\'' || line[loc[5]] == '(') {
			continue
		}
		if looksLikeSecretKey(key) && !isPlaceholderSecretValue(value) {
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
		"dummy", "sample", "xxxx", "****", "{{", "}}", "<", ">", "://", "${{",
		"secret_reference", "env.",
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

func sanitizeExcerpt(line string) string {
	line = strings.TrimSpace(line)
	if line == "" {
		return ""
	}
	line = reSecretMaskURL.ReplaceAllString(line, "${1}[redacted]@")
	line = reAuthSchemeMask.ReplaceAllString(line, "${1}[redacted]")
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
	if utf8.RuneCountInString(line) > MaxExcerptRunes {
		line = truncateRunes(line, MaxExcerptRunes) + "..."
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
