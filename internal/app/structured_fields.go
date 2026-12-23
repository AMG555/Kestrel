package app

import (
	"fmt"
	"regexp"
	"strings"

	"kestrel/internal/report"
)

var (
	cweIDPattern = regexp.MustCompile(`(?i)^CWE-[0-9]{1,6}$`)
	cveIDPattern = regexp.MustCompile(`(?i)^CVE-[0-9]{4}-[0-9]{4,}$`)
)

// normalizeIdentifierList validates a comma/semicolon/whitespace separated list
// of taxonomy identifiers, upper-cases them, removes duplicates in place and
// joins them with ", ". Empty input stays empty so optional fields remain so.
func normalizeIdentifierList(raw, label string, pattern *regexp.Regexp) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	// Models often spell "no identifier" explicitly when an optional taxonomy
	// field does not apply. Treat a bare placeholder as an omitted field rather
	// than rejecting the whole finding; mixed lists still fail closed.
	switch strings.ToLower(raw) {
	case "none", "n/a", "na", "null", "nil", "-":
		return "", nil
	}
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	})
	seen := make(map[string]bool, len(fields))
	out := make([]string, 0, len(fields))
	for _, field := range fields {
		value := strings.ToUpper(strings.TrimSpace(field))
		if value == "" {
			continue
		}
		if !pattern.MatchString(value) {
			return "", fmt.Errorf("invalid %s value %q; expected %s identifier", label, field, label)
		}
		if !seen[value] {
			seen[value] = true
			out = append(out, value)
		}
	}
	return strings.Join(out, ", "), nil
}

func normalizeCWEList(raw string) (string, error) {
	value, err := normalizeIdentifierList(raw, "CWE", cweIDPattern)
	if err != nil {
		return "", fmt.Errorf("cwe must be CWE-<number> (comma-separated for multiple): %w", err)
	}
	return value, nil
}

func normalizeCVEList(raw string) (string, error) {
	value, err := normalizeIdentifierList(raw, "CVE", cveIDPattern)
	if err != nil {
		return "", fmt.Errorf("cve must be CVE-<year>-<number> (comma-separated for multiple): %w", err)
	}
	return value, nil
}

// validateCVSSVectorInput accepts an optional CVSS v3 base vector, returns the
// canonical vector and server-computed base score, and rejects malformed input
// rather than persisting a score the server did not calculate.
func validateCVSSVectorInput(raw string) (vector string, score float64, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", 0, nil
	}
	res, err := report.ParseCVSSVectorStrict(raw)
	if err != nil {
		return "", 0, err
	}
	return res.Vector, res.Score, nil
}
