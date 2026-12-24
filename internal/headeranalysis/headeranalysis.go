// Package headeranalysis performs deterministic, local-only passive analysis of
// HTTP response hardening headers.
//
// It never sends a request, never executes anything and never records a
// finding. It reads a caller-supplied response header map and reports bounded
// observations (leads) about security-relevant header and cookie attributes.
// Set-Cookie values are never returned: only the cookie name and parsed
// attribute flags appear in the result. Leads are triage hints, not proof that
// a vulnerability exists or that a response is exploitable.
package headeranalysis

import (
	"mime"
	"net/url"
	"sort"
	"strings"
)

const (
	// MaxHeaders is the maximum number of header names processed.
	MaxHeaders = 200
	// MaxHeaderValues is the maximum total header values processed.
	MaxHeaderValues = 256
	// MaxHeaderNameBytes is the maximum accepted header name length.
	MaxHeaderNameBytes = 256
	// MaxHeaderValueBytes is the maximum accepted single header value length.
	MaxHeaderValueBytes = 8192
	// MaxURLBytes is the maximum accepted URL argument length.
	MaxURLBytes = 2048
	// MaxCookies is the maximum number of Set-Cookie lines summarized.
	MaxCookies = 50
	// MaxLeads is the maximum number of observations returned.
	MaxLeads = 100
	// MaxCookieNameBytes is the maximum accepted cookie name length.
	MaxCookieNameBytes = 128

	maxCSPDirectives = 64
	maxHSTSCount     = 15552000 // 180 days in seconds
)

// Closed category vocabulary for leads.
const (
	CategoryCSP                = "csp"
	CategoryHSTS               = "hsts"
	CategoryContentTypeOptions = "x_content_type_options"
	CategoryFrameProtection    = "frame_protection"
	CategoryReferrerPolicy     = "referrer_policy"
	CategoryCookie             = "cookie"
	CategoryCORS               = "cors"
)

// Closed confidence vocabulary for leads.
const (
	ConfidenceHigh   = "high"
	ConfidenceMedium = "medium"
	ConfidenceLow    = "low"
)

// Closed rule vocabulary for leads.
const (
	RuleCSPMissing                    = "csp_missing"
	RuleCSPEmpty                      = "csp_empty"
	RuleCSPScriptPolicyMissing        = "csp_script_policy_missing"
	RuleCSPUnsafeInline               = "csp_unsafe_inline"
	RuleCSPUnsafeEval                 = "csp_unsafe_eval"
	RuleCSPWildcardScriptSource       = "csp_wildcard_script_source"
	RuleHSTSMissing                   = "hsts_missing"
	RuleHSTSInvalidMaxAge             = "hsts_invalid_max_age"
	RuleHSTSShortMaxAge               = "hsts_short_max_age"
	RuleHSTSIgnoredOverHTTP           = "hsts_ignored_over_http"
	RuleXContentTypeOptionsMissing    = "x_content_type_options_missing"
	RuleXContentTypeOptionsInvalid    = "x_content_type_options_invalid"
	RuleClickjackingProtectionMissing = "clickjacking_protection_missing"
	RuleXFrameOptionsInvalid          = "x_frame_options_invalid"
	RuleReferrerPolicyMissing         = "referrer_policy_missing"
	RuleReferrerPolicyUnsafeURL       = "referrer_policy_unsafe_url"
	RuleCookieMissingSecure           = "cookie_missing_secure"
	RuleCookieMissingHTTPOnly         = "cookie_missing_httponly"
	RuleCookieMissingSameSite         = "cookie_missing_samesite"
	RuleCookieSameSiteInvalid         = "cookie_samesite_invalid"
	RuleCookieSameSiteNoneNoSecure    = "cookie_samesite_none_without_secure"
	RuleCookiePrefixViolation         = "cookie_prefix_violation"
	RuleCORSWildcardOrigin            = "cors_wildcard_origin"
	RuleCORSWildcardCredentials       = "cors_wildcard_with_credentials"
	RuleCORSNullOrigin                = "cors_null_origin"
	RuleCORSMultipleAllowOrigin       = "cors_multiple_allow_origin"
)

// Input is a caller-supplied HTTP response capture. URL is optional and only
// its scheme is inspected; no request is made.
type Input struct {
	URL     string
	Headers map[string][]string
}

// Lead is one deterministic passive observation. Detail is always a fixed
// bounded phrase or canonical token, never raw header or cookie content.
type Lead struct {
	Rule       string `json:"rule"`
	Category   string `json:"category"`
	Confidence string `json:"confidence"`
	Header     string `json:"header"`
	Cookie     string `json:"cookie,omitempty"`
	Detail     string `json:"detail,omitempty"`
}

// CookieSummary describes parsed Set-Cookie attributes without exposing the
// cookie value.
type CookieSummary struct {
	Name          string `json:"name"`
	Prefix        string `json:"prefix,omitempty"`
	Secure        bool   `json:"secure"`
	HTTPOnly      bool   `json:"http_only"`
	SameSite      string `json:"same_site"`
	DomainPresent bool   `json:"domain_present,omitempty"`

	hostPrefixViolation bool
}

// Result is the deterministic output of one Analyze call.
type Result struct {
	URLScheme        string          `json:"url_scheme"`
	ContentTypeClass string          `json:"content_type_class"`
	Cookies          []CookieSummary `json:"cookies"`
	Leads            []Lead          `json:"leads"`
	SkippedHeaders   int             `json:"skipped_headers,omitempty"`
	SkippedCookies   int             `json:"skipped_cookies,omitempty"`
	Truncated        bool            `json:"truncated,omitempty"`
}

// Summary is a compact bounded aggregation suitable for persisted crawl node
// attributes and crawl-level summaries.
type Summary struct {
	LeadCount   int            `json:"lead_count"`
	RuleCounts  map[string]int `json:"rule_counts,omitempty"`
	CookieCount int            `json:"cookie_count"`
}

// Analyze inspects the supplied response headers without any network or
// execution and returns bounded, deterministic observations.
func Analyze(in Input) Result {
	res := Result{
		Cookies: []CookieSummary{},
		Leads:   []Lead{},
	}
	res.URLScheme = classifyScheme(in.URL)

	headers, skippedHeaders, truncated := canonicalHeaders(in.Headers)
	res.SkippedHeaders = skippedHeaders
	if truncated {
		res.Truncated = true
	}

	contentType := firstHeader(headers, "content-type")
	res.ContentTypeClass = classifyContentType(contentType)
	isHTML := res.ContentTypeClass == "html"
	scheme := res.URLScheme

	var leads []Lead
	add := func(rule, category, confidence, header, cookie, detail string) {
		leads = append(leads, Lead{
			Rule:       rule,
			Category:   category,
			Confidence: confidence,
			Header:     header,
			Cookie:     cookie,
			Detail:     detail,
		})
	}

	// Content-Security-Policy.
	cspPresent := len(headers["content-security-policy"]) > 0
	cspValues := headerValues(headers, "content-security-policy")
	var cspProtection, cspScriptPolicy, cspUnsafeInline, cspUnsafeEval, cspWildcard, cspEmpty bool
	if cspPresent && len(cspValues) == 0 {
		cspEmpty = true
	} else {
		cspProtection, cspScriptPolicy, cspUnsafeInline, cspUnsafeEval, cspWildcard, cspEmpty = analyzeCSP(cspValues)
	}
	if cspEmpty {
		add(RuleCSPEmpty, CategoryCSP, ConfidenceMedium, "Content-Security-Policy", "", "header is present but contains no non-empty policy")
	} else if !cspPresent && isHTML {
		add(RuleCSPMissing, CategoryCSP, ConfidenceMedium, "Content-Security-Policy", "", "no Content-Security-Policy header on an HTML response")
	}
	if !cspEmpty && cspPresent {
		if !cspScriptPolicy {
			add(RuleCSPScriptPolicyMissing, CategoryCSP, ConfidenceMedium, "Content-Security-Policy", "", "no effective script-src or default-src restriction")
		} else {
			if cspUnsafeInline {
				add(RuleCSPUnsafeInline, CategoryCSP, ConfidenceMedium, "Content-Security-Policy", "", "unsafe-inline is allowed by the effective script policy")
			}
			if cspUnsafeEval {
				add(RuleCSPUnsafeEval, CategoryCSP, ConfidenceMedium, "Content-Security-Policy", "", "unsafe-eval is allowed by the effective script policy")
			}
			if cspWildcard {
				add(RuleCSPWildcardScriptSource, CategoryCSP, ConfidenceMedium, "Content-Security-Policy", "", "wildcard source is allowed by the effective script policy")
			}
		}
	}

	// Strict-Transport-Security.
	hstsValues := headerValues(headers, "strict-transport-security")
	hstsPresent := len(headers["strict-transport-security"]) > 0
	if hstsPresent {
		maxAge, valid, zero := parseHSTS(hstsValues)
		switch {
		case !valid:
			add(RuleHSTSInvalidMaxAge, CategoryHSTS, ConfidenceMedium, "Strict-Transport-Security", "", "header has a missing or invalid max-age directive")
		case zero:
			add(RuleHSTSShortMaxAge, CategoryHSTS, ConfidenceMedium, "Strict-Transport-Security", "", "max-age is zero and disables HSTS")
		case maxAge < maxHSTSCount:
			add(RuleHSTSShortMaxAge, CategoryHSTS, ConfidenceMedium, "Strict-Transport-Security", "", "max-age is below 180 days")
		}
		if scheme == "http" {
			add(RuleHSTSIgnoredOverHTTP, CategoryHSTS, ConfidenceLow, "Strict-Transport-Security", "", "HSTS header is ignored over plaintext http")
		}
	} else if scheme == "https" {
		add(RuleHSTSMissing, CategoryHSTS, ConfidenceMedium, "Strict-Transport-Security", "", "no Strict-Transport-Security header on an https response")
	}

	// X-Content-Type-Options.
	xctoPresent := len(headers["x-content-type-options"]) > 0
	if !xctoPresent {
		add(RuleXContentTypeOptionsMissing, CategoryContentTypeOptions, ConfidenceLow, "X-Content-Type-Options", "", "no X-Content-Type-Options header")
	} else if !validNoSniff(headerValues(headers, "x-content-type-options")) {
		add(RuleXContentTypeOptionsInvalid, CategoryContentTypeOptions, ConfidenceHigh, "X-Content-Type-Options", "", "header value is not nosniff")
	}

	// Clickjacking protection (HTML responses only).
	if isHTML && !cspProtection {
		xfoValues := headerValues(headers, "x-frame-options")
		if len(headers["x-frame-options"]) == 0 {
			add(RuleClickjackingProtectionMissing, CategoryFrameProtection, ConfidenceMedium, "X-Frame-Options", "", "no X-Frame-Options header and no CSP frame-ancestors directive")
		} else if !validXFrameOptions(xfoValues) {
			add(RuleXFrameOptionsInvalid, CategoryFrameProtection, ConfidenceHigh, "X-Frame-Options", "", "header value is not DENY or SAMEORIGIN")
		}
	}

	// Referrer-Policy.
	if len(headers["referrer-policy"]) == 0 {
		if isHTML {
			add(RuleReferrerPolicyMissing, CategoryReferrerPolicy, ConfidenceLow, "Referrer-Policy", "", "no Referrer-Policy header on an HTML response")
		}
	} else if referrerPolicyUnsafe(headerValues(headers, "referrer-policy")) {
		add(RuleReferrerPolicyUnsafeURL, CategoryReferrerPolicy, ConfidenceMedium, "Referrer-Policy", "", "unsafe-url is the effective policy")
	}

	// Set-Cookie attribute analysis. Values are never retained or returned.
	cookieValues := rawHeaderValues(headers, "set-cookie")
	for _, raw := range cookieValues {
		summary, ok := parseCookie(raw)
		if !ok {
			res.SkippedCookies++
			continue
		}
		if len(res.Cookies) >= MaxCookies {
			res.SkippedCookies++
			res.Truncated = true
			continue
		}
		res.Cookies = append(res.Cookies, summary)
		cookieLeads := cookieLeads(summary, scheme)
		for _, lead := range cookieLeads {
			add(lead.Rule, lead.Category, lead.Confidence, lead.Header, lead.Cookie, lead.Detail)
		}
	}

	// CORS response headers.
	acao := headerValues(headers, "access-control-allow-origin")
	credentials := headerTrue(headerValues(headers, "access-control-allow-credentials"))
	if len(acao) > 0 {
		if len(acao) > 1 || anyContains(acao, ",") {
			add(RuleCORSMultipleAllowOrigin, CategoryCORS, ConfidenceMedium, "Access-Control-Allow-Origin", "", "multiple or comma-separated allow-origin values are invalid")
		} else {
			value := strings.TrimSpace(acao[0])
			switch {
			case value == "*":
				if credentials {
					add(RuleCORSWildcardCredentials, CategoryCORS, ConfidenceHigh, "Access-Control-Allow-Origin", "", "wildcard allow-origin is combined with allow-credentials true")
				} else {
					add(RuleCORSWildcardOrigin, CategoryCORS, ConfidenceLow, "Access-Control-Allow-Origin", "", "wildcard allow-origin permits any origin")
				}
			case strings.EqualFold(value, "null"):
				add(RuleCORSNullOrigin, CategoryCORS, ConfidenceMedium, "Access-Control-Allow-Origin", "", "allow-origin is set to null")
			}
		}
	}

	sortLeads(leads)
	if len(leads) > MaxLeads {
		leads = leads[:MaxLeads]
		res.Truncated = true
	}
	if leads == nil {
		leads = []Lead{}
	}
	res.Leads = leads
	return res
}

// Summarize returns a compact summary for persisted discovery attributes.
func Summarize(r Result) Summary {
	s := Summary{LeadCount: len(r.Leads), CookieCount: len(r.Cookies)}
	for _, lead := range r.Leads {
		if s.RuleCounts == nil {
			s.RuleCounts = map[string]int{}
		}
		s.RuleCounts[lead.Rule]++
	}
	return s
}

// MergeSummaries combines compact per-node summaries. Counts are summed and
// rule keys stay within the closed rule vocabulary.
func MergeSummaries(summaries ...Summary) Summary {
	out := Summary{RuleCounts: map[string]int{}}
	for _, s := range summaries {
		out.LeadCount += s.LeadCount
		out.CookieCount += s.CookieCount
		for rule, count := range s.RuleCounts {
			if count > 0 {
				out.RuleCounts[rule] += count
			}
		}
	}
	if len(out.RuleCounts) == 0 {
		out.RuleCounts = nil
	}
	return out
}

func classifyScheme(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "unknown"
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Scheme == "" {
		return "unknown"
	}
	switch strings.ToLower(parsed.Scheme) {
	case "https":
		return "https"
	case "http":
		return "http"
	default:
		return "other"
	}
}

func canonicalHeaders(in map[string][]string) (map[string][]string, int, bool) {
	out := make(map[string][]string)
	keys := make([]string, 0, len(in))
	for name := range in {
		keys = append(keys, name)
	}
	sort.Strings(keys)
	skipped := 0
	truncated := false
	values := 0
	for _, rawName := range keys {
		name := strings.ToLower(strings.TrimSpace(rawName))
		if name == "" || len(name) > MaxHeaderNameBytes || !validHeaderName(name) {
			skipped++
			continue
		}
		if len(out) >= MaxHeaders && len(out[name]) == 0 {
			truncated = true
			continue
		}
		for _, rawValue := range in[rawName] {
			if values >= MaxHeaderValues {
				truncated = true
				break
			}
			value := rawValue
			if len(value) > MaxHeaderValueBytes {
				value = value[:MaxHeaderValueBytes]
				truncated = true
			}
			out[name] = append(out[name], value)
			values++
		}
	}
	return out, skipped, truncated
}

func validHeaderName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			continue
		}
		switch c {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
			continue
		default:
			return false
		}
	}
	return true
}

func rawHeaderValues(headers map[string][]string, name string) []string {
	return headers[strings.ToLower(name)]
}

func headerValues(headers map[string][]string, name string) []string {
	var out []string
	for _, value := range rawHeaderValues(headers, name) {
		trimmed := strings.TrimSpace(value)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func firstHeader(headers map[string][]string, name string) string {
	values := headerValues(headers, name)
	if len(values) == 0 {
		return ""
	}
	return values[0]
}

func classifyContentType(value string) string {
	if strings.TrimSpace(value) == "" {
		return "unknown"
	}
	mediaType, _, err := mime.ParseMediaType(value)
	if err != nil {
		mediaType = strings.ToLower(strings.TrimSpace(strings.Split(value, ";")[0]))
	}
	mediaType = strings.ToLower(strings.TrimSpace(mediaType))
	switch {
	case mediaType == "text/html" || mediaType == "application/xhtml+xml":
		return "html"
	case mediaType == "application/json" || strings.HasSuffix(mediaType, "+json"):
		return "json"
	case strings.HasPrefix(mediaType, "text/"):
		return "text"
	case mediaType == "":
		return "unknown"
	default:
		return "other"
	}
}

type cspPolicy struct {
	directives map[string][]string
	script     []string
	hasScript  bool
}

func parseCSPPolicy(raw string) cspPolicy {
	policy := cspPolicy{directives: map[string][]string{}}
	for _, part := range strings.Split(raw, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		fields := strings.Fields(part)
		if len(fields) == 0 {
			continue
		}
		name := strings.ToLower(fields[0])
		if !validHeaderName(name) {
			continue
		}
		if _, exists := policy.directives[name]; exists {
			continue
		}
		if len(policy.directives) >= maxCSPDirectives {
			break
		}
		policy.directives[name] = fields[1:]
	}
	if script, ok := policy.directives["script-src"]; ok {
		policy.script = script
		policy.hasScript = true
	} else if script, ok := policy.directives["default-src"]; ok {
		policy.script = script
		policy.hasScript = true
	}
	return policy
}

func analyzeCSP(values []string) (frameProtection, hasScriptPolicy, unsafeInline, unsafeEval, wildcard, empty bool) {
	if len(values) == 0 {
		return false, false, false, false, false, false
	}
	var policies []cspPolicy
	for _, value := range values {
		if strings.TrimSpace(value) == "" {
			continue
		}
		policy := parseCSPPolicy(value)
		if len(policy.directives) == 0 {
			continue
		}
		policies = append(policies, policy)
	}
	if len(policies) == 0 {
		return false, false, false, false, false, true
	}
	frameProtection = false
	allHaveScript := true
	allUnsafeInline := true
	allUnsafeEval := true
	allWildcard := true
	for _, policy := range policies {
		if hasFrameAncestorsProtection(policy) {
			frameProtection = true
		}
		if !policy.hasScript {
			allHaveScript = false
			// An unrestricted policy allows every script source, so it does not
			// block any of the weakness capabilities.
			continue
		}
		nonceOrHash := hasNonceOrHash(policy.script)
		if nonceOrHash || !tokenPresent(policy.script, "'unsafe-inline'") {
			allUnsafeInline = false
		}
		if !tokenPresent(policy.script, "'unsafe-eval'") {
			allUnsafeEval = false
		}
		if !tokenPresent(policy.script, "*") {
			allWildcard = false
		}
	}
	if !allHaveScript {
		// If every policy lacks an effective script directive, scripts are
		// completely unrestricted. If at least one policy has one, the
		// intersection is enforced, so missing script directives in another
		// policy only preserve the capabilities the restrictive policies allow.
		everyUnrestricted := true
		for _, policy := range policies {
			if policy.hasScript {
				everyUnrestricted = false
				break
			}
		}
		if everyUnrestricted {
			return frameProtection, false, false, false, false, false
		}
	}
	if !allUnsafeInline && !allUnsafeEval && !allWildcard {
		return frameProtection, true, false, false, false, false
	}
	return frameProtection, true, allUnsafeInline, allUnsafeEval, allWildcard, false
}

func hasFrameAncestorsProtection(policy cspPolicy) bool {
	tokens, ok := policy.directives["frame-ancestors"]
	if !ok {
		return false
	}
	if len(tokens) == 0 {
		return false
	}
	for _, token := range tokens {
		if token == "*" {
			return false
		}
	}
	return true
}

func hasNonceOrHash(tokens []string) bool {
	for _, token := range tokens {
		lower := strings.ToLower(strings.Trim(token, "'\""))
		if strings.HasPrefix(lower, "nonce-") || strings.HasPrefix(lower, "sha256-") || strings.HasPrefix(lower, "sha384-") || strings.HasPrefix(lower, "sha512-") {
			return true
		}
	}
	return false
}

func tokenPresent(tokens []string, target string) bool {
	for _, token := range tokens {
		if strings.EqualFold(token, target) {
			return true
		}
	}
	return false
}

func parseHSTS(values []string) (maxAge int64, valid bool, zero bool) {
	if len(values) != 1 {
		return 0, false, false
	}
	found := false
	for _, part := range strings.Split(values[0], ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		name := part
		value := ""
		if idx := strings.IndexByte(part, '='); idx >= 0 {
			name = strings.TrimSpace(part[:idx])
			value = strings.TrimSpace(part[idx+1:])
		}
		if !strings.EqualFold(name, "max-age") {
			continue
		}
		if found {
			return 0, false, false
		}
		found = true
		if value == "" || len(value) > 18 {
			return 0, false, false
		}
		var parsed int64
		for i := 0; i < len(value); i++ {
			c := value[i]
			if c < '0' || c > '9' {
				return 0, false, false
			}
			parsed = parsed*10 + int64(c-'0')
		}
		maxAge = parsed
	}
	if !found {
		return 0, false, false
	}
	return maxAge, true, maxAge == 0
}

func validNoSniff(values []string) bool {
	if len(values) != 1 {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(values[0]), "nosniff")
}

func validXFrameOptions(values []string) bool {
	if len(values) != 1 {
		return false
	}
	value := strings.TrimSpace(values[0])
	return strings.EqualFold(value, "deny") || strings.EqualFold(value, "sameorigin")
}

func referrerPolicyUnsafe(values []string) bool {
	tokens := splitCommaTokens(values)
	if len(tokens) == 0 {
		return false
	}
	// Browsers use the last recognized token in a comma-separated fallback
	// list; an unrecognized trailing token leaves the previous recognized one.
	effective := ""
	for _, token := range tokens {
		lower := strings.ToLower(token)
		if isKnownReferrerPolicy(lower) {
			effective = lower
		}
	}
	return effective == "unsafe-url"
}

func isKnownReferrerPolicy(token string) bool {
	switch token {
	case "no-referrer", "no-referrer-when-downgrade", "origin", "origin-when-cross-origin",
		"same-origin", "strict-origin", "strict-origin-when-cross-origin", "unsafe-url":
		return true
	default:
		return false
	}
}

func parseCookie(raw string) (CookieSummary, bool) {
	parts := strings.Split(raw, ";")
	if len(parts) == 0 {
		return CookieSummary{}, false
	}
	first := strings.TrimSpace(parts[0])
	if first == "" {
		return CookieSummary{}, false
	}
	eq := strings.IndexByte(first, '=')
	if eq <= 0 {
		return CookieSummary{}, false
	}
	name := strings.TrimSpace(first[:eq])
	if name == "" || len(name) > MaxCookieNameBytes || !validCookieName(name) {
		return CookieSummary{}, false
	}
	summary := CookieSummary{Name: name, SameSite: "unspecified"}
	if strings.HasPrefix(name, "__Host-") {
		summary.Prefix = "__Host-"
	} else if strings.HasPrefix(name, "__Secure-") {
		summary.Prefix = "__Secure-"
	}
	pathValue := ""
	pathSeen := false
	sameSiteSeen := false
	sameSiteRaw := ""
	for _, part := range parts[1:] {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		attrName := part
		attrValue := ""
		if idx := strings.IndexByte(part, '='); idx >= 0 {
			attrName = strings.TrimSpace(part[:idx])
			attrValue = strings.TrimSpace(part[idx+1:])
		}
		switch strings.ToLower(attrName) {
		case "secure":
			summary.Secure = true
		case "httponly":
			summary.HTTPOnly = true
		case "samesite":
			sameSiteSeen = true
			sameSiteRaw = attrValue
		case "domain":
			if attrValue != "" {
				summary.DomainPresent = true
			}
		case "path":
			pathSeen = true
			pathValue = attrValue
		}
	}
	if sameSiteSeen {
		switch strings.ToLower(sameSiteRaw) {
		case "strict", "lax", "none":
			summary.SameSite = strings.ToLower(sameSiteRaw)
		default:
			summary.SameSite = "invalid"
		}
	}
	summary.hostPrefixViolation = summary.Prefix == "__Host-" && (!summary.Secure || !pathSeen || pathValue != "/" || summary.DomainPresent)
	return summary, true
}

func validCookieName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c <= 0x20 || c >= 0x7f {
			return false
		}
		switch c {
		case '"', ',', ';', '\\':
			return false
		}
	}
	return true
}

func cookieLeads(summary CookieSummary, scheme string) []Lead {
	var leads []Lead
	add := func(rule, confidence, detail string) {
		leads = append(leads, Lead{
			Rule:       rule,
			Category:   CategoryCookie,
			Confidence: confidence,
			Header:     "Set-Cookie",
			Cookie:     summary.Name,
			Detail:     detail,
		})
	}
	if summary.Prefix == "__Host-" {
		if summary.hostPrefixViolation {
			add(RuleCookiePrefixViolation, ConfidenceHigh, "__Host- prefix requires Secure, Path=/ and no Domain attribute")
		}
	} else if summary.Prefix == "__Secure-" && !summary.Secure {
		add(RuleCookiePrefixViolation, ConfidenceHigh, "__Secure- prefix requires the Secure attribute")
	}
	if scheme == "https" && !summary.Secure {
		add(RuleCookieMissingSecure, ConfidenceMedium, "cookie on an https response lacks the Secure attribute")
	}
	if !summary.HTTPOnly {
		add(RuleCookieMissingHTTPOnly, ConfidenceLow, "cookie lacks the HttpOnly attribute")
	}
	switch summary.SameSite {
	case "unspecified":
		add(RuleCookieMissingSameSite, ConfidenceLow, "cookie lacks the SameSite attribute")
	case "invalid":
		add(RuleCookieSameSiteInvalid, ConfidenceMedium, "cookie has an invalid SameSite value")
	case "none":
		if !summary.Secure {
			add(RuleCookieSameSiteNoneNoSecure, ConfidenceHigh, "SameSite=None requires the Secure attribute")
		}
	}
	return leads
}

func headerTrue(values []string) bool {
	for _, value := range values {
		if strings.EqualFold(strings.TrimSpace(value), "true") {
			return true
		}
	}
	return false
}

func splitCommaTokens(values []string) []string {
	var out []string
	for _, value := range values {
		for _, token := range strings.Split(value, ",") {
			token = strings.TrimSpace(token)
			if token != "" {
				out = append(out, token)
			}
		}
	}
	return out
}

func anyContains(values []string, needle string) bool {
	for _, value := range values {
		if strings.Contains(value, needle) {
			return true
		}
	}
	return false
}

func sortLeads(leads []Lead) {
	sort.SliceStable(leads, func(i, j int) bool {
		a, b := leads[i], leads[j]
		if a.Category != b.Category {
			return a.Category < b.Category
		}
		if a.Rule != b.Rule {
			return a.Rule < b.Rule
		}
		if a.Cookie != b.Cookie {
			return a.Cookie < b.Cookie
		}
		if a.Header != b.Header {
			return a.Header < b.Header
		}
		return a.Detail < b.Detail
	})
}
