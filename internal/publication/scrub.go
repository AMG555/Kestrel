package publication

import (
	"bytes"
	"fmt"
	"net/url"
	"strings"
)

// ScrubProducerIdentity removes every occurrence of the given needles from
// content using several independent passes — raw, URL-percent-encoded, and
// JSON-escaped — then hard-fails if any needle still survives in any of those
// forms. The multiple passes matter because a producer directory can appear in
// a report as a plain path, a percent-encoded URL, or a JSON-escaped string;
// scrubbing only one form leaves a fingerprint behind.
func ScrubProducerIdentity(content []byte, needles []string) ([]byte, error) {
	out := content
	for _, needle := range needles {
		needle = strings.TrimSpace(needle)
		if needle == "" {
			continue
		}
		for _, variant := range encodings(needle) {
			out = bytes.ReplaceAll(out, []byte(variant), []byte("[redacted]"))
		}
	}

	// Independent final pass: refuse to publish if any form survived.
	for _, needle := range needles {
		needle = strings.TrimSpace(needle)
		if needle == "" {
			continue
		}
		for _, variant := range encodings(needle) {
			if bytes.Contains(out, []byte(variant)) {
				return nil, fmt.Errorf("publication: producer identity %q survived scrubbing", variant)
			}
		}
	}
	return out, nil
}

// encodings returns the representations of a needle that a scrub must cover.
func encodings(needle string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	add(needle)
	add(url.QueryEscape(needle))  // space -> +, / -> %2F
	add(url.PathEscape(needle))   // space -> %20, / -> %2F
	add(jsonEscapeSimple(needle)) // backslashes doubled
	add(strings.ReplaceAll(needle, "\\", "/"))
	add(strings.ReplaceAll(needle, "/", "\\"))
	return out
}

// jsonEscapeSimple escapes backslashes and double quotes the way encoding/json
// does for the common ASCII case, without pulling in the full encoder.
func jsonEscapeSimple(s string) string {
	s = strings.ReplaceAll(s, "\\", "\\\\")
	s = strings.ReplaceAll(s, "\"", "\\\"")
	return s
}
