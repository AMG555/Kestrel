package modeltier

import (
	"testing"

	"kestrel/internal/config"
)

func enabledPolicy() Policy {
	return Policy{Enabled: true, Rules: DefaultRules()}
}

// TestClassifyOrdering pins the "first match wins" contract: a cheap variant of
// a strong family must land in the economy tier, not the family's tier.
func TestClassifyOrdering(t *testing.T) {
	p := enabledPolicy()
	cases := []struct {
		model string
		want  Tier
	}{
		{"gpt-4o-mini", Economy},
		{"gpt-4o", Standard},
		{"claude-3-5-sonnet", Standard},
		{"claude-3-haiku", Economy},
		{"gemini-1.5-flash", Economy},
		{"mistral-small", Economy},
		{"o1-mini", Economy},
		{"o3-mini", Economy},
		{"claude-opus-4", Frontier},
		{"llama-3.1-405b", Frontier},
		{"llama-3.1-8b", Economy},
	}
	for _, tc := range cases {
		got, ok := p.Classify(tc.model)
		if !ok || got != tc.want {
			t.Fatalf("Classify(%q) = (%q, %v), want (%q, true)", tc.model, got, ok, tc.want)
		}
	}
}

// TestClassifyUnmatched: a model we do not recognise is left alone so an
// unrecorded or novel model never produces a spurious annotation.
func TestClassifyUnmatched(t *testing.T) {
	p := enabledPolicy()
	for _, m := range []string{"", "   ", "some-internal-model", "kestrel-homegrown"} {
		if tier, ok := p.Classify(m); ok {
			t.Fatalf("Classify(%q) = (%q, true), want no match", m, tier)
		}
	}
}

// TestEffectiveConfidenceNeverSilentlyDiscards covers the caps and, crucially,
// that the agent's own confidence is not mutated: the annotation reports a
// separate Label plus a Discounted flag.
func TestEffectiveConfidenceCaps(t *testing.T) {
	p := enabledPolicy()
	cases := []struct {
		name       string
		agentConf  string
		verified   bool
		model      string
		wantLabel  string
		wantDiscnt bool
	}{
		{"economy overclaim", "high", false, "gpt-4o-mini", "low", true},
		{"economy honest", "low", false, "gpt-4o-mini", "low", false},
		{"standard overclaim", "high", false, "claude-3-5-sonnet", "medium", true},
		{"standard honest", "medium", false, "claude-3-5-sonnet", "medium", false},
		{"frontier overclaim", "high", false, "claude-opus-4", "high", false},
		{"frontier unset", "", false, "claude-opus-4", "high", false},
		{"economy unset", "", false, "gemini-flash", "low", false},
		{"verified economy", "low", true, "gpt-4o-mini", "high", false},
		{"verified unset", "", true, "gemini-flash", "high", false},
	}
	for _, tc := range cases {
		ann, ok := p.EffectiveConfidence(tc.agentConf, tc.verified, tc.model)
		if !ok {
			t.Fatalf("%s: expected an annotation", tc.name)
		}
		if ann.Label != tc.wantLabel {
			t.Fatalf("%s: label = %q, want %q", tc.name, ann.Label, tc.wantLabel)
		}
		if ann.Discounted != tc.wantDiscnt {
			t.Fatalf("%s: discounted = %v, want %v", tc.name, ann.Discounted, tc.wantDiscnt)
		}
		if ann.Reason == "" {
			t.Fatalf("%s: reason must be populated", tc.name)
		}
	}
}

// TestEffectiveConfidenceSilentCases: disabled, no model, or unmatched model
// must all return ok=false so callers emit nothing.
func TestEffectiveConfidenceSilentCases(t *testing.T) {
	disabled := Policy{Enabled: false, Rules: DefaultRules()}
	if _, ok := disabled.EffectiveConfidence("high", false, "gpt-4o-mini"); ok {
		t.Fatal("disabled policy must not annotate")
	}
	p := enabledPolicy()
	if _, ok := p.EffectiveConfidence("high", false, ""); ok {
		t.Fatal("empty model must not annotate")
	}
	if _, ok := p.EffectiveConfidence("high", false, "unrecognised-model"); ok {
		t.Fatal("unmatched model must not annotate")
	}
}

// TestFromConfigDefaults: an empty config enables annotation and keeps the
// built-in table; enabled=false is honoured; custom rules replace the defaults.
func TestFromConfigDefaults(t *testing.T) {
	p := FromConfig(config.FindingReliabilityConfig{})
	if !p.Enabled {
		t.Fatal("empty config should default to enabled")
	}
	if _, ok := p.Classify("gpt-4o-mini"); !ok {
		t.Fatal("default rules should still classify built-in families")
	}

	off := false
	p = FromConfig(config.FindingReliabilityConfig{Enabled: &off})
	if p.Enabled {
		t.Fatal("explicit enabled=false must be honoured")
	}

	p = FromConfig(config.FindingReliabilityConfig{
		Rules: []config.ModelTierRule{{Pattern: "homegrown", Tier: "economy"}},
	})
	if _, ok := p.Classify("gpt-4o-mini"); ok {
		t.Fatal("custom rules must replace the defaults")
	}
	if tier, ok := p.Classify("my-homegrown-1"); !ok || tier != Economy {
		t.Fatalf("custom rule not applied: (%q, %v)", tier, ok)
	}

	// A rule with an unknown tier is dropped rather than stored unclassifiable.
	p = FromConfig(config.FindingReliabilityConfig{
		Rules: []config.ModelTierRule{{Pattern: "weird", Tier: "galactic"}},
	})
	if _, ok := p.Classify("weird-model"); ok {
		t.Fatal("unknown tier must not be accepted")
	}
}
