// Package modeltier classifies the model that produced a finding into a coarse
// capability tier and derives a machine-readable confidence cap for inferential
// findings.
//
// The point is trust when models are mixed: roadmap item 2.16 lets a sub-agent
// run on a cheaper model, and a finding that model inferred should not read the
// same as one a strong model stood behind. The annotation never overwrites the
// agent's own confidence — it records a separate cap plus whether that cap is
// below the agent's claim — so the report shows both and a reader can decide.
//
// Only a positive classification is annotated. A model that matches no rule is
// left alone, so an unrecognised or unrecorded model produces no noise.
package modeltier

import (
	"strings"

	"kestrel/internal/config"
)

// Tier is a coarse capability class for a model id.
type Tier string

const (
	// Frontier is the strongest, most expensive class.
	Frontier Tier = "frontier"
	// Standard is a capable mid class.
	Standard Tier = "standard"
	// Economy is the cheapest class, most prone to a shallow inference.
	Economy Tier = "economy"
)

// Rule maps a case-insensitive substring of a model id to a tier.
type Rule struct {
	Pattern string
	Tier    Tier
}

// Policy classifies models and derives confidence caps.
type Policy struct {
	Enabled bool
	Rules   []Rule
}

// Annotation is the machine-derived reliability note for one finding.
type Annotation struct {
	// Tier is the classified tier of the source model.
	Tier Tier `json:"tier"`
	// Label is the effective confidence cap (low/medium/high).
	Label string `json:"label"`
	// Discounted is true when the cap is below the agent's own confidence.
	Discounted bool `json:"discounted"`
	// Reason is a short human-readable explanation.
	Reason string `json:"reason"`
}

// DefaultRules is the built-in heuristic table. It is intentionally small and
// conservative: only models that are clearly a cheap "mini" class or clearly a
// top class are classified; anything else stays unannotated. Order matters —
// the first match wins, so economy markers are checked before family markers
// (e.g. "gpt-4o-mini" must land in economy, not standard).
func DefaultRules() []Rule {
	return []Rule{
		// Economy: the cheap tiers of common families.
		{"mini", Economy},
		{"nano", Economy},
		{"flash", Economy},
		{"haiku", Economy},
		{"small", Economy},
		{"lite", Economy},
		{"-1.5b", Economy},
		{"-1b", Economy},
		{"-3b", Economy},
		{"-4b", Economy},
		{"-7b", Economy},
		{"-8b", Economy},
		// Frontier: the top tiers.
		{"opus", Frontier},
		{"-405b", Frontier},
		{"gpt-5", Frontier},
		{"o1-", Frontier},
		{"o3-", Frontier},
		{"o1 ", Frontier},
		{"o3 ", Frontier},
		// Standard: capable mid families.
		{"sonnet", Standard},
		{"gpt-4o", Standard},
		{"gpt-4.1", Standard},
		{"deepseek", Standard},
		{"qwen", Standard},
		{"mistral", Standard},
	}
}

// FromConfig builds a policy from configuration. Custom rules replace the
// built-in table; an empty rule list keeps the defaults.
func FromConfig(c config.FindingReliabilityConfig) Policy {
	p := Policy{Enabled: c.EnabledEffective(), Rules: DefaultRules()}
	if len(c.Rules) > 0 {
		rules := make([]Rule, 0, len(c.Rules))
		for _, r := range c.Rules {
			pat := strings.ToLower(strings.TrimSpace(r.Pattern))
			tier := normalizeTier(r.Tier)
			if pat == "" || tier == "" {
				continue
			}
			rules = append(rules, Rule{Pattern: pat, Tier: tier})
		}
		if len(rules) > 0 {
			p.Rules = rules
		}
	}
	return p
}

func normalizeTier(s string) Tier {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case string(Frontier):
		return Frontier
	case string(Standard):
		return Standard
	case string(Economy):
		return Economy
	default:
		return ""
	}
}

// Classify returns the tier for a model id, and whether any rule matched.
func (p Policy) Classify(model string) (Tier, bool) {
	m := strings.ToLower(strings.TrimSpace(model))
	if m == "" {
		return "", false
	}
	for _, r := range p.Rules {
		if r.Pattern != "" && strings.Contains(m, r.Pattern) {
			return r.Tier, true
		}
	}
	return "", false
}

// ceiling is the maximum confidence an inferential finding may carry for a tier.
func ceiling(t Tier) string {
	switch t {
	case Frontier:
		return "high"
	case Standard:
		return "medium"
	case Economy:
		return "low"
	default:
		return ""
	}
}

func rank(confidence string) int {
	switch strings.ToLower(strings.TrimSpace(confidence)) {
	case "low":
		return 1
	case "medium":
		return 2
	case "high":
		return 3
	default:
		return 0
	}
}

// EffectiveConfidence derives the reliability annotation for a finding.
//
//	verified     the non-LLM oracle proved the finding; evidence outranks model
//	             tier, so the cap is lifted to high and nothing is discounted.
//	inferential  the agent inferred the finding; its confidence is capped by the
//	             source-model tier, and Discounted reports whether the cap cut
//	             below what the agent claimed.
//
// It returns ok=false when annotation is disabled, the model is empty, or the
// model matches no rule — in which case callers must emit nothing.
func (p Policy) EffectiveConfidence(agentConfidence string, verified bool, model string) (Annotation, bool) {
	if !p.Enabled {
		return Annotation{}, false
	}
	tier, matched := p.Classify(model)
	if !matched {
		return Annotation{}, false
	}

	if verified {
		return Annotation{
			Tier:       tier,
			Label:      "high",
			Discounted: false,
			Reason:     "proven by a non-LLM oracle; model tier does not apply",
		}, true
	}

	cap := ceiling(tier)
	agentRank := rank(agentConfidence)
	if agentRank == 0 {
		return Annotation{
			Tier:       tier,
			Label:      cap,
			Discounted: false,
			Reason:     "no agent confidence; capped by " + string(tier) + " model tier",
		}, true
	}
	if agentRank > rank(cap) {
		return Annotation{
			Tier:       tier,
			Label:      cap,
			Discounted: true,
			Reason:     "agent claimed " + strings.ToLower(strings.TrimSpace(agentConfidence)) + "; capped for a " + string(tier) + " model",
		}, true
	}
	return Annotation{
		Tier:       tier,
		Label:      strings.ToLower(strings.TrimSpace(agentConfidence)),
		Discounted: false,
		Reason:     "within the " + string(tier) + " model tier",
	}, true
}
