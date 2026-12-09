package verify

import (
	"net/url"
	"strings"
	"time"
)

// Recipe is an explicit, operator-supplied verification plan for a finding.
// Kestrel does not guess exploit payloads for arbitrary targets; a recipe names
// the injection point and the payloads, so the oracle verifies rather than
// detects. Every field is optional and a missing field simply disables the
// corresponding rung.
type Recipe struct {
	// URL should contain the {PAYLOAD} placeholder at the injection point. When
	// it does not, the payload is appended as the kestrel_probe query parameter.
	URL    string `json:"url"`
	Method string `json:"method,omitempty"`

	ExploitPayload   string `json:"exploit_payload,omitempty"`
	BenignPayload    string `json:"benign_payload,omitempty"`
	SuccessSignature string `json:"success_signature,omitempty"`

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
		ID:               id,
		URL:              target,
		Method:           strings.TrimSpace(r.Method),
		ExploitPayload:   r.ExploitPayload,
		BenignPayload:    r.BenignPayload,
		SuccessSignature: r.SuccessSignature,
		DelayPayload:     r.DelayPayload,
		OOBPayload:       r.OOBPayload,
		OOBToken:         r.OOBToken,
	}
	if r.MinDelayMS > 0 {
		c.MinDelaySignal = msToDuration(r.MinDelayMS)
	}
	if r.BaselineMS > 0 {
		c.BaselineDelay = msToDuration(r.BaselineMS)
	}
	return c
}

// DefaultRecipe derives a conservative, honest starting plan from a finding:
// it treats the finding's target as a URL, appends a deterministic probe token,
// and verifies differential reflection. It never invents an exploit-specific
// payload, so rungs that need one (timing, OOB) stay disabled.
func DefaultRecipe(findingID, target string) Recipe {
	if !looksLikeHTTPURL(target) {
		return Recipe{}
	}
	token := "kestrelprobe" + shortToken(findingID)
	return Recipe{
		URL:              withProbePlaceholder(target),
		ExploitPayload:   token,
		BenignPayload:    "kestrelbenign" + shortToken(findingID),
		SuccessSignature: token,
	}
}

// withProbePlaceholder ensures the target carries an injection placeholder so
// the exploitable parameter is exactly the appended probe parameter.
func withProbePlaceholder(target string) string {
	if strings.Contains(target, payloadPlaceholder) {
		return target
	}
	u, err := url.Parse(target)
	if err != nil {
		return target
	}
	q := u.Query()
	q.Set(probeParam, payloadPlaceholder)
	u.RawQuery = q.Encode()
	return u.String()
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
