// Package threatmodel stores a reusable threat model keyed by the normalized
// identity of the target it describes.
//
// A threat model is expensive to build and cheap to reuse: the trust
// boundaries, entry points, assets and threats for a target do not change
// between runs, so a fresh assessment should start from the model a previous
// run left behind rather than reconstruct it. Keying the store on a
// *normalized* identity — the host of a URL, the network of a CIDR, the
// lower-cased name of a bare host — means two runs that name the same target
// differently (a trailing slash, an explicit port, http vs https) still resolve
// to one model.
//
// The package is pure: it defines the model, its identity, and its validation,
// but no persistence. The datastore layer stores the model under
// (project_id, identity); the identity never escapes the project it was
// recorded in.
package threatmodel

import (
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
)

// Bounds keep one model a structured document rather than a dumping ground.
const (
	// MaxSummaryRunes bounds the free-text summary.
	MaxSummaryRunes = 2000
	// MaxThreats bounds how many threats one model may carry.
	MaxThreats = 200
	// MaxListItems bounds each list-valued field (assets, entry points, ...).
	MaxListItems = 200
	// MaxItemRunes bounds one list item.
	MaxItemRunes = 500
	// MaxMitigationsPerThreat bounds the mitigations listed for one threat.
	MaxMitigationsPerThreat = 20
)

// validRatings is the closed vocabulary for a threat's likelihood and impact.
var validRatings = map[string]bool{"low": true, "medium": true, "high": true}

// Threat is one threat in a model.
type Threat struct {
	ID          string   `json:"id,omitempty"`
	Title       string   `json:"title"`
	Category    string   `json:"category,omitempty"`
	Component   string   `json:"component,omitempty"`
	Likelihood  string   `json:"likelihood,omitempty"` // low | medium | high
	Impact      string   `json:"impact,omitempty"`     // low | medium | high
	Mitigations []string `json:"mitigations,omitempty"`
}

// Model is the threat model for one normalized target identity within one
// project.
type Model struct {
	Identity        string    `json:"identity"`
	ProjectID       string    `json:"project_id,omitempty"`
	Target          string    `json:"target,omitempty"`
	Summary         string    `json:"summary,omitempty"`
	Assets          []string  `json:"assets,omitempty"`
	TrustBoundaries []string  `json:"trust_boundaries,omitempty"`
	EntryPoints     []string  `json:"entry_points,omitempty"`
	Threats         []Threat  `json:"threats,omitempty"`
	Assumptions     []string  `json:"assumptions,omitempty"`
	Version         int       `json:"version"`
	CreatedAt       time.Time `json:"created_at,omitempty"`
	UpdatedAt       time.Time `json:"updated_at,omitempty"`
}

// Identity returns a stable, normalized key for a target: the network of a
// CIDR, the host of a URL (scheme, path, port and query dropped), or the
// lower-cased host of a bare name. An empty or unparseable target falls back to
// its trimmed, lower-cased form so a caller still gets a deterministic key.
func Identity(target string) string {
	t := strings.TrimSpace(target)
	if t == "" {
		return ""
	}
	if _, network, err := net.ParseCIDR(t); err == nil {
		return network.String()
	}
	if u, err := url.Parse(t); err == nil && u.Host != "" {
		return strings.ToLower(u.Hostname())
	}
	lowered := strings.ToLower(t)
	lowered = strings.TrimPrefix(lowered, "https://")
	lowered = strings.TrimPrefix(lowered, "http://")
	if host := hostOnly(lowered); host != "" {
		return host
	}
	return strings.TrimRight(lowered, "/")
}

// hostOnly strips a port and any path from a bare host token.
func hostOnly(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		return h
	}
	if i := strings.IndexByte(s, '/'); i >= 0 {
		return s[:i]
	}
	return s
}

// Normalize canonicalizes a model in place — derives the identity from the
// target when absent, trims free text, lower-cases ratings, defaults the
// version — and then validates it. It returns the first problem rather than a
// partial model.
func (m *Model) Normalize() error {
	if m == nil {
		return fmt.Errorf("threat model is nil")
	}
	m.Target = strings.TrimSpace(m.Target)
	m.Identity = strings.TrimSpace(m.Identity)
	if m.Identity == "" {
		m.Identity = Identity(m.Target)
	}
	m.Summary = strings.TrimSpace(m.Summary)
	m.Assets = normalizeList(m.Assets)
	m.TrustBoundaries = normalizeList(m.TrustBoundaries)
	m.EntryPoints = normalizeList(m.EntryPoints)
	m.Assumptions = normalizeList(m.Assumptions)
	for i := range m.Threats {
		t := &m.Threats[i]
		t.ID = strings.TrimSpace(t.ID)
		t.Title = strings.TrimSpace(t.Title)
		t.Category = strings.TrimSpace(t.Category)
		t.Component = strings.TrimSpace(t.Component)
		t.Likelihood = strings.ToLower(strings.TrimSpace(t.Likelihood))
		t.Impact = strings.ToLower(strings.TrimSpace(t.Impact))
		t.Mitigations = normalizeList(t.Mitigations)
		if len(t.Mitigations) > MaxMitigationsPerThreat {
			t.Mitigations = t.Mitigations[:MaxMitigationsPerThreat]
		}
	}
	if m.Version <= 0 {
		m.Version = 1
	}
	return validateModel(m)
}

// Validate checks a model without mutating it. Callers that want
// canonicalization use Normalize.
func Validate(m *Model) error {
	if m == nil {
		return fmt.Errorf("threat model is nil")
	}
	return validateModel(m)
}

func validateModel(m *Model) error {
	if strings.TrimSpace(m.Identity) == "" {
		return fmt.Errorf("threat model requires a target identity")
	}
	if strings.TrimSpace(m.Summary) == "" {
		return fmt.Errorf("threat model requires a summary")
	}
	if len([]rune(m.Summary)) > MaxSummaryRunes {
		return fmt.Errorf("threat model summary is too long (max %d characters)", MaxSummaryRunes)
	}
	if len(m.Threats) > MaxThreats {
		return fmt.Errorf("threat model has too many threats (%d, max %d)", len(m.Threats), MaxThreats)
	}
	seen := make(map[string]bool, len(m.Threats))
	for i := range m.Threats {
		t := &m.Threats[i]
		if strings.TrimSpace(t.Title) == "" {
			return fmt.Errorf("threat %d has no title", i+1)
		}
		if t.Likelihood != "" && !validRatings[t.Likelihood] {
			return fmt.Errorf("threat %q has invalid likelihood %q (want low, medium or high)", t.Title, t.Likelihood)
		}
		if t.Impact != "" && !validRatings[t.Impact] {
			return fmt.Errorf("threat %q has invalid impact %q (want low, medium or high)", t.Title, t.Impact)
		}
		key := strings.ToLower(t.Title)
		if seen[key] {
			return fmt.Errorf("duplicate threat title %q", t.Title)
		}
		seen[key] = true
	}
	return nil
}

// normalizeList trims each item, drops empties and duplicates
// (case-insensitively), caps item length and the list length, and returns nil
// for an empty result so the JSON stays clean.
func normalizeList(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	seen := make(map[string]struct{}, len(in))
	for _, raw := range in {
		item := strings.TrimSpace(raw)
		if item == "" {
			continue
		}
		runes := []rune(item)
		if len(runes) > MaxItemRunes {
			item = strings.TrimSpace(string(runes[:MaxItemRunes]))
		}
		key := strings.ToLower(item)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, item)
		if len(out) >= MaxListItems {
			break
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
