package multiagent

import (
	"strings"

	"kestrel/internal/config"
)

// subAgentOpenAIConfig returns a copy of the base model config with a
// sub-agent's per-agent overrides applied. An empty override inherits the base
// value, so an unconfigured sub-agent builds exactly the same model as before —
// the override is purely additive.
//
// Two knobs are supported (roadmap item 2.16, "effort-model tiering"):
//   - Model: run this specialist on a different model id (e.g. a cheaper one)
//     while the primary agent and other sub-agents keep the default.
//   - Effort: change the reasoning effort for this sub-agent alone, so it can be
//     made cheaper or more careful without editing its instruction.
//
// Only the primary model selection is overridden. Global retry/failover policy
// still applies, so a failing sub-agent degrades through the same channels as
// the main agent rather than silently switching to an untested model.
func subAgentOpenAIConfig(base config.OpenAIConfig, sub config.MultiAgentSubConfig) config.OpenAIConfig {
	out := base
	if m := strings.TrimSpace(sub.Model); m != "" {
		out.Model = m
	}
	if e := strings.TrimSpace(sub.Effort); e != "" {
		// Effort values are gateway-specific and passed through as-is once
		// normalized to lower case; an unknown value is the provider's to reject.
		out.Reasoning.Effort = strings.ToLower(e)
	}
	return out
}
