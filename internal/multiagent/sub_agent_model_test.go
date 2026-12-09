package multiagent

import (
	"testing"

	"kestrel/internal/config"
)

func TestSubAgentOpenAIConfig_EmptyInheritsBase(t *testing.T) {
	base := config.OpenAIConfig{
		Model:     "gpt-4o",
		Reasoning: config.OpenAIReasoningConfig{Effort: "high"},
	}
	got := subAgentOpenAIConfig(base, config.MultiAgentSubConfig{})
	if got.Model != "gpt-4o" {
		t.Fatalf("empty override changed model: %q", got.Model)
	}
	if got.Reasoning.Effort != "high" {
		t.Fatalf("empty override changed effort: %q", got.Reasoning.Effort)
	}
	// The base must not be mutated (value copy semantics).
	if base.Model != "gpt-4o" || base.Reasoning.Effort != "high" {
		t.Fatalf("base config was mutated: %+v", base)
	}
}

func TestSubAgentOpenAIConfig_OverridesModelAndEffort(t *testing.T) {
	base := config.OpenAIConfig{
		Model:     "gpt-4o",
		Reasoning: config.OpenAIReasoningConfig{Effort: "high"},
	}
	got := subAgentOpenAIConfig(base, config.MultiAgentSubConfig{Model: " gpt-4o-mini ", Effort: "LOW"})
	if got.Model != "gpt-4o-mini" {
		t.Fatalf("model override = %q", got.Model)
	}
	if got.Reasoning.Effort != "low" {
		t.Fatalf("effort override should be lower-cased: %q", got.Reasoning.Effort)
	}
	if base.Model != "gpt-4o" || base.Reasoning.Effort != "high" {
		t.Fatalf("base config was mutated: %+v", base)
	}
}

func TestSubAgentOpenAIConfig_PartialOverride(t *testing.T) {
	base := config.OpenAIConfig{
		Model:     "gpt-4o",
		Reasoning: config.OpenAIReasoningConfig{Effort: "high"},
	}
	// Effort-only override keeps the base model.
	got := subAgentOpenAIConfig(base, config.MultiAgentSubConfig{Effort: "medium"})
	if got.Model != "gpt-4o" {
		t.Fatalf("effort-only override changed model: %q", got.Model)
	}
	if got.Reasoning.Effort != "medium" {
		t.Fatalf("effort = %q", got.Reasoning.Effort)
	}

	// Model-only override keeps the base effort.
	got = subAgentOpenAIConfig(base, config.MultiAgentSubConfig{Model: "gpt-4o-mini"})
	if got.Reasoning.Effort != "high" {
		t.Fatalf("model-only override changed effort: %q", got.Reasoning.Effort)
	}
}
