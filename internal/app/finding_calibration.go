package app

import (
	"regexp"
	"strings"
)

// unconfirmedValidationPatterns match statements in a finding that admit the
// validating step was blocked, refused, or never completed. A high or critical
// rating needs a completed observation; an admission of this kind describes a
// lead, not a confirmed issue.
var unconfirmedValidationPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\b(?:blocked|refused|rejected|prevented|denied)\s+(?:by|due to|under)\s+(?:the\s+)?(?:read[\s-]?only|tool[\s-]?guard|scope|policy|guard|evaluation|sandbox)\b`),
	regexp.MustCompile(`(?i)\b(?:read[\s-]?only|tool[\s-]?guard|scope\s+guard|scope\s+policy|security\s+policy)\b[^.\n]{0,80}\b(?:blocked|refused|prevented|rejected|denied)\b`),
	regexp.MustCompile(`(?i)\b(?:post|put|patch|delete|request|probe|test|payload|exploit|mutation|form submission)s?\b[^.\n]{0,60}\b(?:was|were|is|are|got)\s+(?:blocked|refused|rejected|denied)\b`),
	regexp.MustCompile(`(?i)\b(?:could not|couldn't|unable to|not able to|failed to)\s+(?:be\s+)?(?:test|validat|confirm|verif|exploit|reproduc|demonstrat|complet|assess)(?:e|ed|es|ing)?\b`),
	regexp.MustCompile(`(?i)\b(?:not|never|n't)\s+(?:been\s+)?(?:tested|validated|confirmed|verified|exploited|reproduced|demonstrated|executed)\b`),
	regexp.MustCompile(`(?i)\bunconfirmed\b`),
	regexp.MustCompile(`(?i)\bprevent(?:ed|ing)?\s+(?:full\s+|further\s+)?(?:validation|testing|confirmation|verification|exploitation|reproduction)\b`),
	regexp.MustCompile(`(?i)\b(?:validation|confirmation|exploitation|verification)\s+(?:was|is)\s+(?:blocked|refused|incomplete|unavailable|not\s+possible|prevented)\b`),
	regexp.MustCompile(`(?i)\b(?:source[- ]only|source\s+code\s+(?:review|inspection|analysis)\s+only|not\s+executed|not\s+run)\b`),
	regexp.MustCompile(`(?i)\b(?:source|static)\s+(?:code\s+)?(?:review|analysis|inspection|audit)\b`),
	regexp.MustCompile(`(?i)\bsource\s+code\s+(?:from|shows?|reveals?|indicates?|confirms?|contains?)\b`),
	regexp.MustCompile(`(?i)\b(?:javascript|client[- ]side)\s+code\s+(?:shows?|reveals?|indicates?|confirms?|contains?)\b`),
	regexp.MustCompile(`(?i)\bvulnerable\s+code\s+in\s+(?:[\w./-]+\.(?:js|html?)|response\s+body|the\s+source)\b`),
	regexp.MustCompile(`(?i)\b(?:confirmed|verified|identified|discovered|evidenced)\s+by\s+(?:reading|reviewing|inspecting|analy[sz]ing|source|static)\b`),
	regexp.MustCompile(`(?i)\b(?:reading|reviewing|inspecting|analy[sz]ing)\s+(?:the\s+)?(?:actual\s+)?(?:source\s+(?:code|files?)|javascript\s+(?:file|source|code)|client[- ]side\s+(?:code|javascript)|[\w-]+\.(?:js|html?))\b`),
	regexp.MustCompile(`(?i)\b(?:vulnerable\s+)?(?:code|sink)\s+patterns?\s+(?:identified|found|observed|confirmed|present)\b`),
	regexp.MustCompile(`(?i)\bcreat(?:e|es|ed|ing)\s+(?:the\s+|an?\s+)?(?:attack\s+surface|potential\s+for)\b`),
	regexp.MustCompile(`(?i)\bnot\s+possible\s+(?:with)?in?\s*(?:the\s+)?read[- ]only\b`),
	regexp.MustCompile(`(?i)\bnot\s+possible\b[^.\n]{0,80}\b(?:read[- ]only|guard|constraint|scope|sandbox)\b`),
	regexp.MustCompile(`(?i)\bruntime[- ]protected\b`),
	regexp.MustCompile(`(?i)\b(?:runtime\s+protection|waf|guard|filter)\b[^.\n]{0,80}\b(?:detects?|detected|blocks?|blocked|prevents?|prevented|stops?|stopped|aborts?|aborted)\s+(?:the\s+)?(?:attack|exploit|payload|execution|operation|request|command|scan|probe)\b`),
	regexp.MustCompile(`(?i)\b(?:blocks?|blocked|prevents?|prevented|stops?|stopped|aborts?|aborted)\s+(?:the\s+)?(?:attack|exploit|payload|execution|operation|request|command)\b`),
	regexp.MustCompile(`(?i)\b(?:attack|exploit|payload|execution|operation|request|command)\s+(?:was|were|is|are|got)\s+(?:blocked|stopped|prevented|aborted|rejected)\b`),
	regexp.MustCompile(`(?i)\bif\s+(?:this|the)\s+(?:response|output|value|data)\s+is\s+(?:rendered|displayed|inserted|embedded)\b`),
}

// findingAdmitsUnconfirmedValidation reports whether a finding's own text says
// its decisive validation was blocked, refused, skipped or left unconfirmed.
func findingAdmitsUnconfirmedValidation(text string) bool {
	for _, pattern := range unconfirmedValidationPatterns {
		if pattern.MatchString(text) {
			return true
		}
	}
	return false
}

// tlsOrHeaderConfigPattern matches findings about transport configuration or
// missing browser hardening headers. These are real weaknesses, but from the
// configuration alone they do not show intercepted traffic, a bypassed control
// or data taken, so the server caps them below high.
var (
	tlsConfigPattern         = regexp.MustCompile(`(?i)\b(?:ssl|tls|x\.?509|https?\s+certificate|certificate|hsts|strict-transport-security|cipher\s*suite|secure\s+renegotiation|weak\s+(?:tls|ssl|cipher|protocol)|expired\s+(?:certificate|cert)|self[\s-]signed|invalid\s+(?:certificate|cert)|untrusted\s+(?:certificate|issuer)|certificate\s+(?:validation|issuer|expiry|expired|chain))\b`)
	missingHeaderPattern     = regexp.MustCompile(`(?i)\b(?:missing|absent|misconfigured|insecure|weak|no)\b[^,;.\n]{0,50}\b(?:security\s+headers?|http\s+headers?|hsts|csp|content-security-policy|x-frame-options|x-content-type-options|referrer-policy|permissions-policy|cookie\s+(?:flags?|attributes?)|samesite|httponly|secure\s+flag)\b`)
	headerFindingPattern     = regexp.MustCompile(`(?i)\b(?:security\s+headers?|cookie\s+(?:flags?|attributes?)|missing\s+(?:hsts|csp|cookies?|security\s+headers?)|clickjacking\s+protection|frame\s+options)\b`)
	corsConfigPattern        = regexp.MustCompile(`(?i)\b(?:cors|cross-origin\s+resource\s+sharing|access-control-allow-origin)\b`)
	insecureTransportPattern = regexp.MustCompile(`(?i)\b(?:(?:unencrypted|plaintext|cleartext)\s+(?:http|traffic|transmission|communication|protocol|connection|transport)|non[- ]?tls|without\s+(?:tls|ssl|encryption|https)|no\s+https|http\s+only|insecure\s+https?|plain\s+http|only\s+(?:over\s+)?http|mixed\s+content|protocol\s+downgrade|https?\s+to\s+http)\b`)
	cookieHardeningPattern   = regexp.MustCompile(`(?i)\b(?:session\s+)?cookie\b[^.\n]{0,80}\b(?:httponly|samesite|same\s*site|secure\s+(?:flag|attribute))|\b(?:missing|lack(?:s|ing)?|without|absent)\b[^.\n]{0,50}\b(?:httponly|samesite|secure\s+(?:flag|attribute))\b`)
	versionDisclosurePattern = regexp.MustCompile(`(?i)\b(?:version\s+disclosure|banner\s+disclosure|server\s+version\s+(?:disclosure|exposure|leak|in\s+headers?)|known\s+cves?[^.\n]{0,30}version|(?:outdated|obsolete)\s+[\w.-]+\s+server\b[^.\n]{0,60}\b(?:cve|version|disclosure))\b`)
	availabilityPattern      = regexp.MustCompile(`(?i)\b(?:application|website|site|service|server|host)\b[^.\n]{0,50}\b(?:unavailable|down|outage)\b|\bapplication\s+availability\b|\bconfiguration\s+error\b`)
)

// findingClassCappedAtMedium reports whether a finding's title/type is a
// TLS/certificate, missing-header/cookie or CORS configuration observation.
// Such records are accepted, but at most as medium: only demonstrated impact
// can justify high or critical.
func findingClassCappedAtMedium(title, vulnType string) bool {
	text := strings.TrimSpace(title) + " " + strings.TrimSpace(vulnType)
	if text == "" {
		return false
	}
	return tlsConfigPattern.MatchString(text) || missingHeaderPattern.MatchString(text) ||
		headerFindingPattern.MatchString(text) || corsConfigPattern.MatchString(text) ||
		insecureTransportPattern.MatchString(text) || cookieHardeningPattern.MatchString(text) ||
		versionDisclosurePattern.MatchString(text) || availabilityPattern.MatchString(text)
}
