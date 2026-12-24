package headeranalysis

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func leadRules(res Result) []string {
	out := make([]string, 0, len(res.Leads))
	for _, lead := range res.Leads {
		out = append(out, lead.Rule)
	}
	return out
}

func hasRule(res Result, rule string) bool {
	for _, lead := range res.Leads {
		if lead.Rule == rule {
			return true
		}
	}
	return false
}

func TestAnalyzeHardenedHTTPSResponseHasNoLeads(t *testing.T) {
	res := Analyze(Input{
		URL: "https://app.example.test/login?token=ignored#fragment",
		Headers: map[string][]string{
			"Content-Type":              {"text/html; charset=utf-8"},
			"Content-Security-Policy":   {"default-src 'self'; script-src 'self'; frame-ancestors 'none'"},
			"Strict-Transport-Security": {"max-age=31536000; includeSubDomains"},
			"X-Content-Type-Options":    {"nosniff"},
			"X-Frame-Options":           {"DENY"},
			"Referrer-Policy":           {"no-referrer"},
			"Set-Cookie":                {"__Host-session=super-secret-cookie-value; Path=/; Secure; HttpOnly; SameSite=Lax"},
		},
	})
	if len(res.Leads) != 0 {
		t.Fatalf("hardened response produced leads: %+v", res.Leads)
	}
	if res.URLScheme != "https" || res.ContentTypeClass != "html" {
		t.Fatalf("scheme/type = %q/%q", res.URLScheme, res.ContentTypeClass)
	}
	if len(res.Cookies) != 1 {
		t.Fatalf("cookies = %+v", res.Cookies)
	}
	c := res.Cookies[0]
	if c.Name != "__Host-session" || c.Prefix != "__Host-" || !c.Secure || !c.HTTPOnly || c.SameSite != "lax" || c.DomainPresent {
		t.Fatalf("cookie summary = %+v", c)
	}
	encoded, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "super-secret-cookie-value") {
		t.Fatalf("result leaked cookie value: %s", encoded)
	}
}

func TestAnalyzeMissingHeadersOnHTTPSHTML(t *testing.T) {
	res := Analyze(Input{
		URL: "https://app.example.test/",
		Headers: map[string][]string{
			"Content-Type": {"text/html"},
		},
	})
	for _, rule := range []string{
		RuleCSPMissing,
		RuleHSTSMissing,
		RuleXContentTypeOptionsMissing,
		RuleClickjackingProtectionMissing,
		RuleReferrerPolicyMissing,
	} {
		if !hasRule(res, rule) {
			t.Fatalf("missing rule %s in %v", rule, leadRules(res))
		}
	}
	if hasRule(res, RuleHSTSIgnoredOverHTTP) || hasRule(res, RuleCookieMissingSecure) {
		t.Fatalf("unexpected scheme-specific lead: %+v", res.Leads)
	}
}

func TestAnalyzeHTTPDoesNotRequireHSTSAndFlagsIgnoredHeader(t *testing.T) {
	base := map[string][]string{
		"Content-Type":           {"application/json"},
		"X-Content-Type-Options": {"nosniff"},
	}
	without := Analyze(Input{URL: "http://app.example.test/api", Headers: base})
	if hasRule(without, RuleHSTSMissing) {
		t.Fatalf("http response must not emit hsts_missing: %+v", without.Leads)
	}
	if hasRule(without, RuleCSPMissing) || hasRule(without, RuleClickjackingProtectionMissing) || hasRule(without, RuleReferrerPolicyMissing) {
		t.Fatalf("html-only leads emitted for json response: %+v", without.Leads)
	}

	withHSTS := make(map[string][]string, len(base)+1)
	for k, v := range base {
		withHSTS[k] = v
	}
	withHSTS["Strict-Transport-Security"] = []string{"max-age=31536000"}
	res := Analyze(Input{URL: "http://app.example.test/api", Headers: withHSTS})
	if !hasRule(res, RuleHSTSIgnoredOverHTTP) {
		t.Fatalf("expected hsts_ignored_over_http: %+v", res.Leads)
	}
}

func TestAnalyzeContentTypeUnknownSkipsHTMLChecks(t *testing.T) {
	res := Analyze(Input{
		URL: "https://app.example.test/",
		Headers: map[string][]string{
			"X-Content-Type-Options": {"nosniff"},
		},
	})
	if res.ContentTypeClass != "unknown" {
		t.Fatalf("content type class = %q", res.ContentTypeClass)
	}
	if hasRule(res, RuleCSPMissing) || hasRule(res, RuleClickjackingProtectionMissing) || hasRule(res, RuleReferrerPolicyMissing) {
		t.Fatalf("html-only lead emitted with unknown content type: %+v", res.Leads)
	}
	if !hasRule(res, RuleHSTSMissing) {
		t.Fatalf("expected hsts_missing for https response without content type: %+v", res.Leads)
	}
}

func TestAnalyzeCSPWeakDirectivesAndIntersection(t *testing.T) {
	cases := []struct {
		name      string
		values    []string
		wantRules []string
		wantNone  []string
	}{
		{
			name:      "unsafe inline and eval",
			values:    []string{"default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'"},
			wantRules: []string{RuleCSPUnsafeInline, RuleCSPUnsafeEval},
			wantNone:  []string{RuleCSPWildcardScriptSource, RuleCSPScriptPolicyMissing},
		},
		{
			name:      "wildcard source",
			values:    []string{"script-src *"},
			wantRules: []string{RuleCSPWildcardScriptSource},
			wantNone:  []string{RuleCSPUnsafeInline},
		},
		{
			name:      "no script directive",
			values:    []string{"frame-ancestors 'none'"},
			wantRules: []string{RuleCSPScriptPolicyMissing},
			wantNone:  []string{RuleCSPUnsafeInline, RuleCSPUnsafeEval, RuleCSPWildcardScriptSource},
		},
		{
			name:      "nonce makes unsafe-inline ignored",
			values:    []string{"script-src 'nonce-abc' 'unsafe-inline'"},
			wantRules: nil,
			wantNone:  []string{RuleCSPUnsafeInline},
		},
		{
			name:      "script-src overrides default-src",
			values:    []string{"default-src 'unsafe-inline' *; script-src 'self'"},
			wantRules: nil,
			wantNone:  []string{RuleCSPUnsafeInline, RuleCSPWildcardScriptSource},
		},
		{
			name:      "multiple policies intersect",
			values:    []string{"script-src 'self' 'unsafe-inline'", "script-src 'self'"},
			wantRules: nil,
			wantNone:  []string{RuleCSPUnsafeInline},
		},
		{
			name:      "restrictive plus unrestricted policy keeps unsafe inline",
			values:    []string{"script-src 'self' 'unsafe-inline'", "img-src 'self'"},
			wantRules: []string{RuleCSPUnsafeInline},
			wantNone:  []string{RuleCSPUnsafeEval},
		},
		{
			name:      "empty policy",
			values:    []string{" ;  "},
			wantRules: []string{RuleCSPEmpty},
			wantNone:  []string{RuleCSPScriptPolicyMissing},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := Analyze(Input{
				URL: "https://app.example.test/",
				Headers: map[string][]string{
					"Content-Type":              {"text/html"},
					"Content-Security-Policy":   tc.values,
					"X-Content-Type-Options":    {"nosniff"},
					"X-Frame-Options":           {"DENY"},
					"Referrer-Policy":           {"no-referrer"},
					"Strict-Transport-Security": {"max-age=31536000"},
				},
			})
			for _, rule := range tc.wantRules {
				if !hasRule(res, rule) {
					t.Fatalf("missing rule %s in %v", rule, leadRules(res))
				}
			}
			for _, rule := range tc.wantNone {
				if hasRule(res, rule) {
					t.Fatalf("unexpected rule %s in %v", rule, leadRules(res))
				}
			}
		})
	}
}

func TestAnalyzeCSPFrameAncestorsSuppressesClickjackingMissing(t *testing.T) {
	res := Analyze(Input{
		URL: "https://app.example.test/",
		Headers: map[string][]string{
			"Content-Type":              {"text/html"},
			"Content-Security-Policy":   {"default-src 'self'; frame-ancestors 'self'"},
			"X-Content-Type-Options":    {"nosniff"},
			"Referrer-Policy":           {"no-referrer"},
			"Strict-Transport-Security": {"max-age=31536000"},
		},
	})
	if hasRule(res, RuleClickjackingProtectionMissing) {
		t.Fatalf("frame-ancestors must satisfy clickjacking check: %+v", res.Leads)
	}
	wildcard := Analyze(Input{
		URL: "https://app.example.test/",
		Headers: map[string][]string{
			"Content-Type":              {"text/html"},
			"Content-Security-Policy":   {"default-src 'self'; frame-ancestors *"},
			"X-Content-Type-Options":    {"nosniff"},
			"Referrer-Policy":           {"no-referrer"},
			"Strict-Transport-Security": {"max-age=31536000"},
		},
	})
	if !hasRule(wildcard, RuleClickjackingProtectionMissing) {
		t.Fatalf("wildcard frame-ancestors must not count as protection: %+v", wildcard.Leads)
	}
}

func TestAnalyzeHSTSParsing(t *testing.T) {
	headers := func(value string) map[string][]string {
		return map[string][]string{
			"Content-Type":              {"application/json"},
			"X-Content-Type-Options":    {"nosniff"},
			"Strict-Transport-Security": {value},
		}
	}
	for _, tc := range []struct {
		value string
		rule  string
	}{
		{"max-age=0", RuleHSTSShortMaxAge},
		{"max-age=3600", RuleHSTSShortMaxAge},
		{"includeSubDomains", RuleHSTSInvalidMaxAge},
		{"max-age=abc", RuleHSTSInvalidMaxAge},
		{"max-age=30; max-age=60", RuleHSTSInvalidMaxAge},
		{"max-age=15552000", ""},
		{"max-age=31536000; includeSubDomains; preload", ""},
	} {
		res := Analyze(Input{URL: "https://app.example.test/", Headers: headers(tc.value)})
		if tc.rule == "" {
			if hasRule(res, RuleHSTSInvalidMaxAge) || hasRule(res, RuleHSTSShortMaxAge) || hasRule(res, RuleHSTSMissing) {
				t.Fatalf("value %q produced unexpected HSTS lead: %+v", tc.value, res.Leads)
			}
			continue
		}
		if !hasRule(res, tc.rule) {
			t.Fatalf("value %q missing rule %s in %v", tc.value, tc.rule, leadRules(res))
		}
	}
	// Multiple headers are invalid rather than silently combined.
	multi := Analyze(Input{
		URL: "https://app.example.test/",
		Headers: map[string][]string{
			"Content-Type":              {"application/json"},
			"X-Content-Type-Options":    {"nosniff"},
			"Strict-Transport-Security": {"max-age=31536000", "max-age=31536000"},
		},
	})
	if !hasRule(multi, RuleHSTSInvalidMaxAge) {
		t.Fatalf("multiple HSTS headers not flagged: %+v", multi.Leads)
	}
}

func TestAnalyzeXContentTypeAndFrameOptions(t *testing.T) {
	base := func() map[string][]string {
		return map[string][]string{
			"Content-Type":              {"text/html"},
			"Content-Security-Policy":   {"default-src 'self'"},
			"Strict-Transport-Security": {"max-age=31536000"},
			"Referrer-Policy":           {"no-referrer"},
		}
	}
	invalid := base()
	invalid["X-Content-Type-Options"] = []string{"sniff"}
	invalid["X-Frame-Options"] = []string{"ALLOWALL"}
	res := Analyze(Input{URL: "https://app.example.test/", Headers: invalid})
	if !hasRule(res, RuleXContentTypeOptionsInvalid) || !hasRule(res, RuleXFrameOptionsInvalid) {
		t.Fatalf("invalid headers not flagged: %+v", res.Leads)
	}
	if hasRule(res, RuleClickjackingProtectionMissing) {
		t.Fatalf("invalid XFO should be x_frame_options_invalid only: %+v", res.Leads)
	}

	multiple := base()
	multiple["X-Content-Type-Options"] = []string{"nosniff", "nosniff"}
	multiple["X-Frame-Options"] = []string{"DENY", "SAMEORIGIN"}
	res = Analyze(Input{URL: "https://app.example.test/", Headers: multiple})
	if !hasRule(res, RuleXContentTypeOptionsInvalid) || !hasRule(res, RuleXFrameOptionsInvalid) {
		t.Fatalf("multiple header values not flagged: %+v", res.Leads)
	}
}

func TestAnalyzeReferrerPolicy(t *testing.T) {
	for _, value := range []string{"unsafe-url", "strict-origin-when-cross-origin, unsafe-url"} {
		res := Analyze(Input{
			URL: "https://app.example.test/",
			Headers: map[string][]string{
				"Content-Type":              {"text/html"},
				"Content-Security-Policy":   {"default-src 'self'; frame-ancestors 'none'"},
				"Strict-Transport-Security": {"max-age=31536000"},
				"X-Content-Type-Options":    {"nosniff"},
				"X-Frame-Options":           {"DENY"},
				"Referrer-Policy":           {value},
			},
		})
		if !hasRule(res, RuleReferrerPolicyUnsafeURL) {
			t.Fatalf("policy %q not flagged: %+v", value, res.Leads)
		}
	}
	res := Analyze(Input{
		URL: "https://app.example.test/",
		Headers: map[string][]string{
			"Content-Type":              {"text/html"},
			"Content-Security-Policy":   {"default-src 'self'; frame-ancestors 'none'"},
			"Strict-Transport-Security": {"max-age=31536000"},
			"X-Content-Type-Options":    {"nosniff"},
			"X-Frame-Options":           {"DENY"},
			"Referrer-Policy":           {"unsafe-url, no-referrer"},
		},
	})
	if hasRule(res, RuleReferrerPolicyUnsafeURL) {
		t.Fatalf("trailing recognized policy must override unsafe-url: %+v", res.Leads)
	}
}

func TestAnalyzeCookieAttributeLeadsAndPrefixes(t *testing.T) {
	headers := map[string][]string{
		"Content-Type":              {"application/json"},
		"Strict-Transport-Security": {"max-age=31536000"},
		"X-Content-Type-Options":    {"nosniff"},
		"Set-Cookie": {
			"plain=secret-one",
			"none=secret-two; Secure; HttpOnly; SameSite=None",
			"badNone=secret-three; HttpOnly; SameSite=None",
			"__Host-bad=secret-four; Path=/admin; Secure; HttpOnly; SameSite=Strict",
			"__Secure-bad=secret-five; HttpOnly; SameSite=Lax",
			"weird=secret-six; SameSite=wat; HttpOnly; Secure",
			"session=secret-seven; Path=/; HttpOnly; Secure; SameSite=Strict; Domain=app.example.test",
		},
	}
	res := Analyze(Input{URL: "https://app.example.test/", Headers: headers})
	for _, secret := range []string{"secret-one", "secret-two", "secret-three", "secret-four", "secret-five", "secret-six", "secret-seven"} {
		encoded, _ := json.Marshal(res)
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("result leaked cookie value %q: %s", secret, encoded)
		}
	}
	if len(res.Cookies) != 7 {
		t.Fatalf("cookie count = %d: %+v", len(res.Cookies), res.Cookies)
	}
	byName := map[string]CookieSummary{}
	for _, c := range res.Cookies {
		byName[c.Name] = c
	}
	if byName["none"].SameSite != "none" || !byName["none"].Secure || !byName["none"].HTTPOnly {
		t.Fatalf("none cookie = %+v", byName["none"])
	}
	if byName["badNone"].SameSite != "none" {
		t.Fatalf("badNone cookie = %+v", byName["badNone"])
	}
	if byName["weird"].SameSite != "invalid" {
		t.Fatalf("weird cookie = %+v", byName["weird"])
	}
	if !byName["session"].DomainPresent {
		t.Fatalf("session domain flag missing: %+v", byName["session"])
	}

	counts := map[string]int{}
	for _, lead := range res.Leads {
		counts[lead.Rule]++
	}
	if counts[RuleCookieMissingSecure] != 3 { // plain, badNone and __Secure-bad over https
		t.Fatalf("missing_secure count = %d in %+v", counts[RuleCookieMissingSecure], res.Leads)
	}
	if counts[RuleCookieMissingHTTPOnly] != 1 { // plain
		t.Fatalf("missing_httponly count = %d", counts[RuleCookieMissingHTTPOnly])
	}
	if counts[RuleCookieMissingSameSite] != 1 { // plain
		t.Fatalf("missing_samesite count = %d", counts[RuleCookieMissingSameSite])
	}
	if counts[RuleCookieSameSiteInvalid] != 1 {
		t.Fatalf("invalid_samesite count = %d", counts[RuleCookieSameSiteInvalid])
	}
	if counts[RuleCookieSameSiteNoneNoSecure] != 1 { // badNone
		t.Fatalf("samesite_none_without_secure count = %d", counts[RuleCookieSameSiteNoneNoSecure])
	}
	if counts[RuleCookiePrefixViolation] != 2 { // __Host-bad and __Secure-bad
		t.Fatalf("prefix violation count = %d in %+v", counts[RuleCookiePrefixViolation], res.Leads)
	}
}

func TestAnalyzeCookieHostPrefixValidAndDomainViolation(t *testing.T) {
	headers := map[string][]string{
		"Content-Type":              {"application/json"},
		"Strict-Transport-Security": {"max-age=31536000"},
		"X-Content-Type-Options":    {"nosniff"},
		"Set-Cookie": {
			"__Host-ok=one; Path=/; Secure; HttpOnly; SameSite=Strict",
			"__Host-domain=two; Path=/; Secure; HttpOnly; SameSite=Strict; Domain=app.example.test",
			"__Secure-ok=three; Secure; HttpOnly; SameSite=Lax",
		},
	}
	res := Analyze(Input{URL: "https://app.example.test/", Headers: headers})
	if len(res.Leads) != 1 || res.Leads[0].Rule != RuleCookiePrefixViolation || res.Leads[0].Cookie != "__Host-domain" {
		t.Fatalf("unexpected leads: %+v", res.Leads)
	}
}

func TestAnalyzeCookieSkippedAndBounds(t *testing.T) {
	headers := map[string][]string{
		"Content-Type":              {"application/json"},
		"Strict-Transport-Security": {"max-age=31536000"},
		"X-Content-Type-Options":    {"nosniff"},
	}
	var cookies []string
	cookies = append(cookies, "novalue", "=empty", "bad name=value", strings.Repeat("a", MaxCookieNameBytes+1)+"=v")
	for i := 0; i < MaxCookies+5; i++ {
		cookies = append(cookies, "c"+string(rune('A'+i%26))+string(rune('0'+i/26))+"=value; Path=/; Secure; HttpOnly; SameSite=Strict")
	}
	headers["Set-Cookie"] = cookies
	res := Analyze(Input{URL: "https://app.example.test/", Headers: headers})
	if len(res.Cookies) != MaxCookies {
		t.Fatalf("cookies = %d, want %d", len(res.Cookies), MaxCookies)
	}
	if res.SkippedCookies != 4+5 {
		t.Fatalf("skipped cookies = %d", res.SkippedCookies)
	}
	if !res.Truncated {
		t.Fatal("expected truncated for excess cookies")
	}
}

func TestAnalyzeCORSLeads(t *testing.T) {
	base := func() map[string][]string {
		return map[string][]string{
			"Content-Type":              {"application/json"},
			"Strict-Transport-Security": {"max-age=31536000"},
			"X-Content-Type-Options":    {"nosniff"},
		}
	}
	wildcard := base()
	wildcard["Access-Control-Allow-Origin"] = []string{"*"}
	res := Analyze(Input{URL: "https://app.example.test/", Headers: wildcard})
	if !hasRule(res, RuleCORSWildcardOrigin) || hasRule(res, RuleCORSWildcardCredentials) {
		t.Fatalf("wildcard leads = %+v", res.Leads)
	}

	creds := base()
	creds["Access-Control-Allow-Origin"] = []string{"*"}
	creds["Access-Control-Allow-Credentials"] = []string{"true"}
	res = Analyze(Input{URL: "https://app.example.test/", Headers: creds})
	if !hasRule(res, RuleCORSWildcardCredentials) || hasRule(res, RuleCORSWildcardOrigin) {
		t.Fatalf("credential wildcard leads = %+v", res.Leads)
	}

	nullOrigin := base()
	nullOrigin["Access-Control-Allow-Origin"] = []string{"null"}
	res = Analyze(Input{URL: "https://app.example.test/", Headers: nullOrigin})
	if !hasRule(res, RuleCORSNullOrigin) {
		t.Fatalf("null origin not flagged: %+v", res.Leads)
	}

	multiple := base()
	multiple["Access-Control-Allow-Origin"] = []string{"https://a.example.test", "https://b.example.test"}
	res = Analyze(Input{URL: "https://app.example.test/", Headers: multiple})
	if !hasRule(res, RuleCORSMultipleAllowOrigin) {
		t.Fatalf("multiple origins not flagged: %+v", res.Leads)
	}

	comma := base()
	comma["Access-Control-Allow-Origin"] = []string{"https://a.example.test, https://b.example.test"}
	res = Analyze(Input{URL: "https://app.example.test/", Headers: comma})
	if !hasRule(res, RuleCORSMultipleAllowOrigin) {
		t.Fatalf("comma origins not flagged: %+v", res.Leads)
	}

	specific := base()
	specific["Access-Control-Allow-Origin"] = []string{"https://app.example.test"}
	specific["Access-Control-Allow-Credentials"] = []string{"true"}
	res = Analyze(Input{URL: "https://app.example.test/", Headers: specific})
	if hasRule(res, RuleCORSWildcardOrigin) || hasRule(res, RuleCORSWildcardCredentials) || hasRule(res, RuleCORSMultipleAllowOrigin) {
		t.Fatalf("specific origin produced CORS lead: %+v", res.Leads)
	}
}

func TestAnalyzeBoundsDeterminismAndSummaries(t *testing.T) {
	headers := map[string][]string{
		"Content-Type":              {"text/html"},
		"Strict-Transport-Security": {"max-age=31536000"},
		"X-Content-Type-Options":    {"nosniff"},
	}
	for i := 0; i < 60; i++ {
		name := "c" + strings.Repeat("x", 4) + string(rune('A'+i%26)) + string(rune('0'+i/26))
		headers["Set-Cookie"] = append(headers["Set-Cookie"], name+"=value; Secure; SameSite=Strict")
	}
	first := Analyze(Input{URL: "https://app.example.test/", Headers: headers})
	second := Analyze(Input{URL: "https://app.example.test/", Headers: headers})
	if !reflect.DeepEqual(first, second) {
		t.Fatal("Analyze is not deterministic")
	}
	if len(first.Leads) > MaxLeads || !first.Truncated {
		t.Fatalf("lead bound/truncation wrong: len=%d truncated=%v", len(first.Leads), first.Truncated)
	}
	if first.SkippedHeaders != 0 {
		t.Fatalf("skipped headers = %d", first.SkippedHeaders)
	}

	// Oversized values, invalid header names and excess values truncate safely.
	overflow := map[string][]string{"Bad Header": {"x"}}
	overflow["X-Test"] = make([]string, MaxHeaderValues+2)
	for i := range overflow["X-Test"] {
		overflow["X-Test"][i] = "v"
	}
	large := Analyze(Input{URL: "https://app.example.test/", Headers: overflow})
	if large.SkippedHeaders != 1 || !large.Truncated {
		t.Fatalf("bounds not applied: skipped=%d truncated=%v", large.SkippedHeaders, large.Truncated)
	}
	tooManyNames := map[string][]string{}
	for i := 0; i < MaxHeaders+5; i++ {
		tooManyNames["X-Head-"+strings.Repeat("a", 1)+string(rune('A'+i%26))+string(rune('A'+i/26))] = []string{"v"}
	}
	tooMany := Analyze(Input{Headers: tooManyNames})
	if !tooMany.Truncated {
		t.Fatal("excess header names did not mark truncation")
	}
	truncVal := Analyze(Input{URL: "https://app.example.test/", Headers: map[string][]string{
		"Set-Cookie": {strings.Repeat("a", MaxHeaderValueBytes+10) + "=v"},
	}})
	if !truncVal.Truncated {
		t.Fatal("oversized header value did not mark truncation")
	}

	s1 := Summarize(Result{Leads: []Lead{{Rule: RuleCSPMissing}, {Rule: RuleCSPMissing}, {Rule: RuleCookieMissingSecure}}, Cookies: []CookieSummary{{Name: "a"}}})
	s2 := Summarize(Result{Leads: []Lead{{Rule: RuleCSPMissing}}, Cookies: []CookieSummary{{Name: "b"}, {Name: "c"}}})
	merged := MergeSummaries(s1, s2)
	if merged.LeadCount != 4 || merged.CookieCount != 3 || merged.RuleCounts[RuleCSPMissing] != 3 || merged.RuleCounts[RuleCookieMissingSecure] != 1 {
		t.Fatalf("merged summary = %+v", merged)
	}
}

func TestAnalyzeSchemeAndContentTypeClasses(t *testing.T) {
	for _, tc := range []struct {
		url, scheme string
	}{
		{"", "unknown"},
		{"https://app.example.test/x", "https"},
		{"HTTP://app.example.test/x", "http"},
		{"ftp://app.example.test/x", "other"},
		{"://bad", "unknown"},
	} {
		res := Analyze(Input{URL: tc.url, Headers: map[string][]string{"Content-Type": {"application/json"}}})
		if res.URLScheme != tc.scheme {
			t.Fatalf("url %q scheme = %q, want %q", tc.url, res.URLScheme, tc.scheme)
		}
	}
	for _, tc := range []struct {
		value string
		want  string
	}{
		{"text/html; charset=utf-8", "html"},
		{"application/xhtml+xml", "html"},
		{"application/json", "json"},
		{"application/problem+json; charset=utf-8", "json"},
		{"text/plain", "text"},
		{"image/png", "other"},
		{"", "unknown"},
		{"not a media type", "other"},
	} {
		res := Analyze(Input{Headers: map[string][]string{"Content-Type": {tc.value}}})
		if res.ContentTypeClass != tc.want {
			t.Fatalf("content type %q class = %q, want %q", tc.value, res.ContentTypeClass, tc.want)
		}
	}
}
