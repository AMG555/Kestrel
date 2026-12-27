package verify

import (
	"crypto/sha256"
	"encoding/binary"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Family names the vulnerability class a derived recipe targets. A family
// selects a conservative probe shape; it is not a claim that the finding is
// proven, only that the oracle compares a class-appropriate signal against a
// benign control.
type Family string

const (
	FamilyReflection       Family = "reflection"
	FamilyXSS              Family = "xss"
	FamilySQLi             Family = "sqli"
	FamilyPathTraversal    Family = "path_traversal"
	FamilyCommandInjection Family = "command_injection"
	FamilySSRF             Family = "ssrf"
	FamilyXXE              Family = "xxe"
	FamilySSTI             Family = "ssti"
)

// Finding is the recorded finding context used to derive a verification recipe.
// Only metadata and target are read; the oracle never follows instructions
// embedded in them.
type Finding struct {
	ID          string
	Target      string
	Title       string
	Description string
	ReproSteps  string
	Evidence    string
	Type        string
	CWE         string
	CVE         string
}

// Recipe is an explicit, operator-supplied verification plan for a finding.
// An empty class recipe stays verbatim; a default recipe may name a class-aware
// probe, and every field is optional. A missing field simply disables the
// corresponding rung.
type Recipe struct {
	// URL should contain the {PAYLOAD} placeholder at the injection point. When
	// it does not, the payload is appended as the kestrel_probe query parameter.
	URL    string `json:"url"`
	Method string `json:"method,omitempty"`

	// Family names the class-aware recipe shape that produced this plan. It is
	// advisory metadata for operators and reports, not a verdict.
	Family Family `json:"family,omitempty"`
	// EngineHints lists template-engine names recognized in the finding
	// metadata that informed probe ordering. It is advisory only: the oracle
	// still tests safe arithmetic probes and a positive result proves
	// evaluation, not which engine is installed.
	EngineHints []string `json:"engine_hints,omitempty"`

	ExploitPayload string `json:"exploit_payload,omitempty"`
	// ExploitPayloads adds alternative exploit probe shapes (for example
	// server-side template expression wrappers) that share one success
	// signature. The differential check tries them in order after the benign
	// control and stops at the first hit.
	ExploitPayloads   []string `json:"exploit_payloads,omitempty"`
	BenignPayload     string   `json:"benign_payload,omitempty"`
	SuccessSignature  string   `json:"success_signature,omitempty"`
	SuccessSignatures []string `json:"success_signatures,omitempty"`
	// RequireContentType, when set, requires the exploit response to carry a
	// Content-Type containing this substring before a differential signature
	// counts as verified. Used by XSS probes so reflection in a JSON or plain
	// text response is not promoted as HTML injection.
	RequireContentType string `json:"require_content_type,omitempty"`

	DelayPayload string `json:"delay_payload,omitempty"`
	MinDelayMS   int    `json:"min_delay_ms,omitempty"`
	BaselineMS   int    `json:"baseline_ms,omitempty"`

	OOBPayload string `json:"oob_payload,omitempty"`
	OOBToken   string `json:"oob_token,omitempty"`
}

// IsZero reports whether the recipe carries no usable input.
func (r Recipe) IsZero() bool {
	return strings.TrimSpace(r.URL) == "" &&
		strings.TrimSpace(r.ExploitPayload) == "" &&
		len(r.ExploitPayloads) == 0 &&
		strings.TrimSpace(r.DelayPayload) == "" &&
		strings.TrimSpace(r.OOBPayload) == ""
}

// Candidate folds a recipe and a fallback target URL into an oracle candidate.
func (r Recipe) Candidate(id, fallbackURL string) Candidate {
	target := strings.TrimSpace(r.URL)
	if target == "" {
		target = strings.TrimSpace(fallbackURL)
	}
	c := Candidate{
		ID:                 id,
		URL:                target,
		Method:             strings.TrimSpace(r.Method),
		ExploitPayload:     r.ExploitPayload,
		ExploitPayloads:    append([]string(nil), r.ExploitPayloads...),
		BenignPayload:      r.BenignPayload,
		SuccessSignature:   r.SuccessSignature,
		SuccessSignatures:  append([]string(nil), r.SuccessSignatures...),
		RequireContentType: r.RequireContentType,
		DelayPayload:       r.DelayPayload,
		OOBPayload:         r.OOBPayload,
		OOBToken:           r.OOBToken,
	}
	if r.MinDelayMS > 0 {
		c.MinDelaySignal = msToDuration(r.MinDelayMS)
	}
	if r.BaselineMS > 0 {
		c.BaselineDelay = msToDuration(r.BaselineMS)
	}
	return c
}

// DefaultRecipe derives a conservative starting plan from just a finding id and
// target. Use RecipeForFinding when the recorded class metadata is available.
func DefaultRecipe(findingID, target string) Recipe {
	return RecipeForFinding(Finding{ID: findingID, Target: target}, "")
}

// RecipeForFinding derives a class-aware but conservative verification plan
// from the finding's recorded metadata. It never invents an exploit chain or a
// payload outside the class's safe probe shape:
//
//   - XSS: a harmless custom HTML element; differential proves the raw element
//     (not an escaped copy) was reflected only for the exploit probe.
//   - SQL injection: a single quote; differential proves a database error
//     signature appears only for the exploit probe.
//   - Path traversal: a traversal path to a standard world-readable file; the
//     differential signature is a passwd-style root entry.
//   - Command injection: a bounded sleep substitution in the timing rung.
//   - SSRF: an out-of-band callback URL when an OOB listener domain is supplied.
//   - XXE: no derived probe, because entity expansion needs an XML body the
//     finding metadata does not reliably identify; supply an explicit recipe.
//   - SSTI: a bounded set of server-side template expression wrappers that
//     evaluate one deterministic arithmetic expression to a three-to-six digit
//     product; the differential check sends the benign control first and then
//     each bounded wrapper, keeping the first positive signal. When the
//     finding metadata explicitly names a template engine, its arithmetic
//     wrapper is tried first and engine-specific wrappers (for example
//     expression inlining or a math tag) are added ahead of the generic
//     wrappers, capped at the oracle's probe limit. This is syntax sampling
//     guided by metadata, not engine fingerprinting.
//   - Everything else: the legacy reflection differential.
//
// A target that is not an absolute http(s) URL yields an empty recipe rather
// than guessing. The oracle remains asymmetric: no positive signal is always
// inconclusive.
func RecipeForFinding(f Finding, oobDomain string) Recipe {
	target := normalizeFindingTarget(f)
	if !looksLikeHTTPURL(target) {
		return Recipe{}
	}
	family := ClassifyFinding(f)
	short := shortToken(f.ID)
	benign := "kestrelbenign" + short
	injected := injectableTargetURL(target, f)

	switch family {
	case FamilyXSS:
		payload := `<kestrel-probe data-token="` + short + `">`
		return Recipe{
			URL:                injected,
			Family:             FamilyXSS,
			ExploitPayload:     payload,
			BenignPayload:      benign,
			SuccessSignature:   payload,
			RequireContentType: "text/html",
		}
	case FamilySQLi:
		errSigs := []string{
			"You have an error in your SQL syntax",
			"SQL syntax",
			"syntax error at or near",
			"unterminated quoted string",
			"unrecognized token",
			"Unclosed quotation mark",
			"quoted string not properly terminated",
			"ORA-00933",
			"ORA-01756",
			"SQLSTATE[",
		}
		return Recipe{
			URL:               injected,
			Family:            FamilySQLi,
			ExploitPayload:    "'",
			BenignPayload:     benign,
			SuccessSignatures: errSigs,
		}
	case FamilyPathTraversal:
		return Recipe{
			URL:               injected,
			Family:            FamilyPathTraversal,
			ExploitPayload:    "../../../../../../etc/passwd",
			BenignPayload:     benign,
			SuccessSignatures: []string{"root:x:0:0:", "root:*:0:0:"},
		}
	case FamilyCommandInjection:
		return Recipe{
			URL:          injected,
			Family:       FamilyCommandInjection,
			DelayPayload: "$(sleep 5)",
			MinDelayMS:   4000,
		}
	case FamilySSRF:
		r := Recipe{URL: injected, Family: FamilySSRF}
		domain := strings.TrimSpace(oobDomain)
		if domain != "" {
			domain = strings.TrimPrefix(strings.TrimPrefix(domain, "http://"), "https://")
			domain = strings.TrimRight(domain, "/")
			r.OOBPayload = "http://" + domain + "/" + short
			// The first DNS label is the session's correlation label, so it
			// matches both DNS-only interactions and the HTTP Host/request line.
			r.OOBToken = strings.SplitN(domain, ".", 2)[0]
		}
		return r
	case FamilyXXE:
		// XXE needs an XML body or an XML-valued parameter that the finding
		// metadata does not reliably identify; leave it to an explicit recipe
		// rather than pretending a reflection probe proves entity expansion.
		return Recipe{URL: injected, Family: FamilyXXE}
	case FamilySSTI:
		expr := sstiExpression(f.ID)
		hints := sstiEngineHints(f)
		return Recipe{
			URL:              injected,
			Family:           FamilySSTI,
			EngineHints:      hints,
			ExploitPayloads:  sstiProbePayloads(f.ID, expr, hints),
			BenignPayload:    benign,
			SuccessSignature: sstiExpectedProduct(f.ID),
		}
	default:
		token := "kestrelprobe" + short
		return Recipe{
			URL:              injected,
			Family:           FamilyReflection,
			ExploitPayload:   token,
			BenignPayload:    benign,
			SuccessSignature: token,
		}
	}
}

var (
	cwe79Pattern   = regexp.MustCompile(`(?i)\bCWE-79\b`)
	cwe89Pattern   = regexp.MustCompile(`(?i)\bCWE-89\b`)
	cwe22Pattern   = regexp.MustCompile(`(?i)\bCWE-(?:22|23)\b`)
	cwe78Pattern   = regexp.MustCompile(`(?i)\bCWE-(?:77|78)\b`)
	cwe918Pattern  = regexp.MustCompile(`(?i)\bCWE-918\b`)
	cwe611Pattern  = regexp.MustCompile(`(?i)\bCWE-611\b`)
	cwe1336Pattern = regexp.MustCompile(`(?i)\bCWE-1336\b`)

	// Acronyms allow an underscore/slug boundary too (reflected_xss), since an
	// underscore is a word character and \b would not match inside it.
	xssPattern   = regexp.MustCompile(`(?i)(cross[-_ ]?site scripting|(?:^|[^a-z0-9])xss(?:[^a-z0-9]|$))`)
	sqliPattern  = regexp.MustCompile(`(?i)(sql[-_ ]+injection|(?:^|[^a-z0-9])sqli(?:[^a-z0-9]|$)|sql[-_ ]+inject)`)
	pathPattern  = regexp.MustCompile(`(?i)(path[-_ ]+traversal|directory[-_ ]+traversal|local[-_ ]+file[-_ ]+inclusion|(?:^|[^a-z0-9])lfi(?:[^a-z0-9]|$))`)
	cmdPattern   = regexp.MustCompile(`(?i)(command[-_ ]+injection|shell[-_ ]+injection|os[-_ ]+command|remote[-_ ]+code[-_ ]+execution|(?:^|[^a-z0-9])rce(?:[^a-z0-9]|$))`)
	ssrfPattern  = regexp.MustCompile(`(?i)(server[-_ ]?side[-_ ]+request[-_ ]+forgery|(?:^|[^a-z0-9])ssrf(?:[^a-z0-9]|$))`)
	xxePattern   = regexp.MustCompile(`(?i)(xml[-_ ]+external[-_ ]+entit|(?:^|[^a-z0-9])xxe(?:[^a-z0-9]|$))`)
	sstiPattern  = regexp.MustCompile(`(?i)((?:^|[^a-z0-9])ssti(?:[^a-z0-9]|$)|server[-_ ]?side[-_ ]+template[-_ ]+injection|template[-_ ]+injection)`)
	cstiPattern  = regexp.MustCompile(`(?i)(client[-_ ]?side[-_ ]+template[-_ ]+injection|(?:^|[^a-z0-9])csti(?:[^a-z0-9]|$)|angular)`)
	httpURLRegex = regexp.MustCompile(`(?i)https?://[^\s"'<>]+`)
)

// ClassifyFinding maps recorded weakness metadata and finding prose onto one
// class family. An explicit CWE takes precedence; prose is only a fallback and
// ambiguous prose falls back to generic reflection rather than guessing.
func ClassifyFinding(f Finding) Family {
	// An explicit weakness id wins, with the dedicated CWE field ahead of a
	// free-form type so a conflicting type cannot silently override it.
	for _, cweText := range []string{f.CWE, f.Type} {
		if family := familyFromCWE(cweText); family != "" {
			return family
		}
	}

	text := strings.Join([]string{f.Title, f.Description, f.Type, f.Evidence, f.ReproSteps}, " ")
	matches := make([]Family, 0, 3)
	add := func(family Family, ok bool) {
		if !ok {
			return
		}
		for _, existing := range matches {
			if existing == family {
				return
			}
		}
		matches = append(matches, family)
	}
	add(FamilySQLi, sqliPattern.MatchString(text))
	add(FamilyXSS, xssPattern.MatchString(text))
	add(FamilyPathTraversal, pathPattern.MatchString(text))
	add(FamilyCommandInjection, cmdPattern.MatchString(text))
	add(FamilySSRF, ssrfPattern.MatchString(text))
	add(FamilyXXE, xxePattern.MatchString(text))
	add(FamilySSTI, sstiPattern.MatchString(text) && !cstiPattern.MatchString(text))
	if len(matches) == 1 {
		return matches[0]
	}
	return FamilyReflection
}

func familyFromCWE(cweText string) Family {
	switch {
	case cwe89Pattern.MatchString(cweText):
		return FamilySQLi
	case cwe79Pattern.MatchString(cweText):
		return FamilyXSS
	case cwe22Pattern.MatchString(cweText):
		return FamilyPathTraversal
	case cwe78Pattern.MatchString(cweText):
		return FamilyCommandInjection
	case cwe918Pattern.MatchString(cweText):
		return FamilySSRF
	case cwe611Pattern.MatchString(cweText):
		return FamilyXXE
	case cwe1336Pattern.MatchString(cweText):
		return FamilySSTI
	}
	return ""
}

// sstiArithmetic derives two deterministic three-digit factors and their
// product from the finding id. The product is not present in the probe text,
// so a response only contains it when a template engine evaluated the
// expression; the benign control still catches accidental collisions.
func sstiArithmetic(id string) (a, b string) {
	sum := sha256.Sum256([]byte("kestrel-ssti:" + id))
	ai := 100 + int(binary.BigEndian.Uint16(sum[0:2]))%900
	bi := 100 + int(binary.BigEndian.Uint16(sum[2:4]))%900
	return strconv.Itoa(ai), strconv.Itoa(bi)
}

func sstiExpression(id string) string {
	a, b := sstiArithmetic(id)
	return a + "*" + b
}

func sstiExpectedProduct(id string) string {
	a, b := sstiArithmetic(id)
	ai, _ := strconv.Atoi(a)
	bi, _ := strconv.Atoi(b)
	return strconv.Itoa(ai * bi)
}

var sstiEnginePatterns = []struct {
	name    string
	pattern *regexp.Regexp
}{
	{name: "jinja2", pattern: regexp.MustCompile(`(?i)\bjinja2?\b`)},
	{name: "twig", pattern: regexp.MustCompile(`(?i)\btwig\b`)},
	{name: "mako", pattern: regexp.MustCompile(`(?i)\bmako\b`)},
	{name: "erb", pattern: regexp.MustCompile(`(?i)\b(?:erb|eruby)\b`)},
	{name: "ejs", pattern: regexp.MustCompile(`(?i)\bejs\b`)},
	{name: "freemarker", pattern: regexp.MustCompile(`(?i)\bfreemarker\b`)},
	{name: "velocity", pattern: regexp.MustCompile(`(?i)\bvelocity\b`)},
	{name: "smarty", pattern: regexp.MustCompile(`(?i)\bsmarty\b`)},
	{name: "thymeleaf", pattern: regexp.MustCompile(`(?i)\bthymeleaf\b`)},
	{name: "spring_el", pattern: regexp.MustCompile(`(?i)\bspring\s*(?:el|expression\s+language)\b|\bspel\b`)},
	{name: "jsp_el", pattern: regexp.MustCompile(`(?i)\b(?:jsp|java)\s*el\b`)},
	{name: "pebble", pattern: regexp.MustCompile(`(?i)\bpebble\b`)},
	{name: "tornado", pattern: regexp.MustCompile(`(?i)\btornado\b`)},
}

// sstiEngineHints returns engine names explicitly mentioned in finding
// metadata, in a stable order. It never infers an engine from the target URL
// or from generic framework names, and engines whose standard templates do not
// evaluate multiplication (for example logic-less mustache engines) are not
// listed.
func sstiEngineHints(f Finding) []string {
	text := strings.Join([]string{f.Title, f.Description, f.Type, f.Evidence, f.ReproSteps}, " ")
	if strings.TrimSpace(text) == "" {
		return nil
	}
	var hints []string
	for _, candidate := range sstiEnginePatterns {
		if candidate.pattern.MatchString(text) {
			hints = append(hints, candidate.name)
		}
	}
	return hints
}

// sstiProbePayloads lists a bounded set of template expression wrappers. Each
// evaluates the same arithmetic to the same product; the differential check
// stops at the first wrapper that evaluates. Engine hints only affect order
// and add bounded engine-specific arithmetic syntax; this is syntax sampling,
// not an engine fingerprint.
func sstiProbePayloads(id, expr string, hints []string) []string {
	varB := "kestrel" + shortToken(id)
	enginePayloads := map[string][]string{
		"jinja2":     {"{{" + expr + "}}"},
		"twig":       {"{{" + expr + "}}"},
		"pebble":     {"{{" + expr + "}}"},
		"tornado":    {"{{" + expr + "}}"},
		"mako":       {"${" + expr + "}"},
		"freemarker": {"${" + expr + "}"},
		"spring_el":  {"${" + expr + "}"},
		"jsp_el":     {"${" + expr + "}"},
		"erb":        {"<%= " + expr + " %>"},
		"ejs":        {"<%= " + expr + " %>"},
		"velocity":   {"#set($" + varB + "=" + expr + ")$" + varB},
		"thymeleaf":  {"[[${" + expr + "}]]", "[(${" + expr + "})]"},
		"smarty":     {`{math equation="` + expr + `"}`},
	}
	seen := map[string]bool{}
	var out []string
	add := func(payload string) {
		if payload == "" || seen[payload] || len(out) >= maxExploitPayloads {
			return
		}
		seen[payload] = true
		out = append(out, payload)
	}
	for _, hint := range hints {
		for _, payload := range enginePayloads[hint] {
			add(payload)
		}
	}
	for _, payload := range []string{
		"{{" + expr + "}}",
		"${" + expr + "}",
		"<%= " + expr + " %>",
		"#set($" + varB + "=" + expr + ")$" + varB,
		"{{=" + expr + "}}",
		"#{" + expr + "}",
	} {
		add(payload)
	}
	return out
}

// normalizeFindingTarget keeps the finding's scope: when the recorded target is
// not itself a URL, only URLs in the prose whose host matches the recorded
// target (or is a subdomain of it) are considered. An unrelated URL mentioned
// in evidence is never adopted as a verification target.
func normalizeFindingTarget(f Finding) string {
	target := strings.TrimSpace(f.Target)
	if looksLikeHTTPURL(target) {
		return strings.SplitN(target, "#", 2)[0]
	}
	for _, text := range []string{f.Evidence, f.ReproSteps, f.Description} {
		for _, raw := range httpURLRegex.FindAllString(text, -1) {
			candidate := strings.TrimRight(raw, ").,;")
			if looksLikeHTTPURL(candidate) && urlMatchesTarget(candidate, target) {
				return strings.SplitN(candidate, "#", 2)[0]
			}
		}
	}
	return target
}

func urlMatchesTarget(candidate, target string) bool {
	target = strings.TrimSpace(target)
	if target == "" {
		return false
	}
	if !strings.Contains(target, "://") {
		target = "http://" + target
	}
	tu, err := url.Parse(target)
	if err != nil || tu.Hostname() == "" {
		return false
	}
	cu, err := url.Parse(candidate)
	if err != nil || cu.Hostname() == "" {
		return false
	}
	targetHost := strings.ToLower(strings.TrimSuffix(tu.Hostname(), "."))
	candidateHost := strings.ToLower(strings.TrimSuffix(cu.Hostname(), "."))
	return candidateHost == targetHost || strings.HasSuffix(candidateHost, "."+targetHost)
}

// injectableTargetURL keeps a URL usable as the oracle's placeholder target.
// If the target already carries query parameters it reuses a parameter named by
// the finding prose (or the sole/first non-pagination parameter), replacing its
// value with {PAYLOAD}; otherwise it appends kestrel_probe.
func injectableTargetURL(target string, f Finding) string {
	if strings.Contains(target, payloadPlaceholder) {
		return target
	}
	u, err := url.Parse(target)
	if err != nil || u.Host == "" {
		return target
	}
	q := u.Query()
	if len(q) > 0 {
		key := chooseInjectionParam(q, f)
		q.Set(key, payloadPlaceholder)
		u.RawQuery = encodeQueryPreservingPlaceholder(q)
		return u.String()
	}
	q.Set(probeParam, payloadPlaceholder)
	u.RawQuery = encodeQueryPreservingPlaceholder(q)
	return u.String()
}

func chooseInjectionParam(q url.Values, f Finding) string {
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if len(keys) == 1 {
		return keys[0]
	}
	text := strings.Join([]string{f.Title, f.Description, f.Evidence, f.ReproSteps}, " ")
	for _, k := range keys {
		re := regexp.MustCompile(`(?i)(?:^|[^a-z0-9_])` + regexp.QuoteMeta(k) + `(?:[^a-z0-9_]|$)`)
		if re.MatchString(text) {
			return k
		}
	}
	common := map[string]bool{"page": true, "limit": true, "offset": true, "sort": true, "order": true}
	for _, k := range keys {
		if !common[strings.ToLower(k)] {
			return k
		}
	}
	return keys[0]
}

func encodeQueryPreservingPlaceholder(q url.Values) string {
	// url.Values.Encode escapes braces; restore the literal placeholder so the
	// oracle's single-pass payload injection sees it.
	return strings.ReplaceAll(q.Encode(), "%7BPAYLOAD%7D", payloadPlaceholder)
}

// looksLikeHTTPURL reports whether s is an absolute http(s) URL.
func looksLikeHTTPURL(s string) bool {
	s = strings.ToLower(strings.TrimSpace(s))
	return strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://")
}

// shortToken derives a short, deterministic, alphanumeric token from an id, so
// repeated verification runs use a stable probe marker.
func shortToken(id string) string {
	var b strings.Builder
	for i := 0; i < len(id) && b.Len() < 8; i++ {
		c := id[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
		}
	}
	if b.Len() == 0 {
		return "token"
	}
	return b.String()
}

func msToDuration(ms int) time.Duration {
	return time.Duration(ms) * time.Millisecond
}
