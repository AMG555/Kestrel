package autofix

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

var (
	rePrivateKeyBlock = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)`)
	reCredentialURL   = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@`)
	reAuthScheme      = regexp.MustCompile(`(?i)(\b(?:authorization|proxy-authorization)["']?\s*[:=]\s*["']?(?:bearer|basic|token)\s+)([A-Za-z0-9._~+/=-]{8,})`)
	reKnownToken      = regexp.MustCompile(`\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b|\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b|\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	reSecretAssign    = regexp.MustCompile(`(?i)((?:password|passwd|secret|token|api[_-]?key|access[_-]?key|authorization|cookie)["']?\s*[:=]\s*["']?)([^"'\s,;&]+)`)
	rePEMHeader       = regexp.MustCompile(`(?m)^-{5}BEGIN [A-Z0-9 ]*PRIVATE KEY-{5}.*$`)
)

// RedactText masks common credential shapes in a diff or captured test output
// while keeping the surrounding text readable. It is conservative: a secret-like
// assignment value is replaced even when it might be a variable reference, and
// control characters are stripped so stored or returned text cannot inject
// terminal escapes. It does not add trust to patched code; it only keeps
// credentials out of persisted proposals and tool responses.
func RedactText(text string) string {
	if text == "" {
		return ""
	}
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	text = rePrivateKeyBlock.ReplaceAllString(text, "[REDACTED PRIVATE KEY]")
	text = rePEMHeader.ReplaceAllString(text, "[REDACTED PRIVATE KEY]")
	text = reCredentialURL.ReplaceAllString(text, "${1}[redacted]@")
	text = reAuthScheme.ReplaceAllString(text, "${1}[redacted]")
	text = reKnownToken.ReplaceAllString(text, "[redacted]")
	text = reSecretAssign.ReplaceAllString(text, "${1}[redacted]")
	text = strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t':
			return r
		case unicode.IsControl(r):
			return -1
		default:
			return r
		}
	}, text)
	return text
}

// truncateUTF8 returns at most max bytes of s without splitting a UTF-8 rune.
func truncateUTF8(s string, limit int) string {
	if limit <= 0 {
		return ""
	}
	if len(s) <= limit {
		return s
	}
	b := []byte(s[:limit])
	for i := 0; i < 4 && len(b) > 0; i++ {
		if utf8.Valid(b) {
			return string(b)
		}
		b = b[:len(b)-1]
	}
	return ""
}
