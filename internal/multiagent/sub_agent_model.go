package multiagent

import (
	"fmt"
	"strings"

	"kestrel/internal/config"
)

// workerModelPlan is the resolved model configuration for one effective worker
// (sub-agent), computed once at run start before any model or tool is built so
// model provenance, pricing and logs all read the same selection.
type workerModelPlan struct {
	// Channel is the resolved ai.channels ID selected for this worker; empty
	// means it inherits the run's primary model configuration.
	Channel string
	Config  config.OpenAIConfig
}

// resolveWorkerModelPlans resolves the per-worker model selection for the
// effective sub-agents. Rotation is deterministic round-robin over
// multi_agent.worker_model_rotation_channels in effective worker order; a
// worker with an explicit channel uses that channel and does not advance the
// rotation cursor. Every configured channel reference must resolve to an
// existing ai.channels entry or the whole run fails closed before any model is
// built. With no rotation list and no explicit channel, every worker inherits
// the run's base model exactly as before.
func resolveWorkerModelPlans(appCfg *config.Config, ma *config.MultiAgentConfig, subs []config.MultiAgentSubConfig) ([]workerModelPlan, error) {
	if appCfg == nil {
		return nil, fmt.Errorf("multiagent: nil config")
	}
	if ma == nil {
		return nil, fmt.Errorf("multiagent: nil multi-agent config")
	}

	type resolvedWorkerChannel struct {
		id  string
		cfg config.OpenAIConfig
	}
	rotationIDs := config.NormalizeAIChannelIDList(ma.WorkerModelRotationChannels)
	rotation := make([]resolvedWorkerChannel, 0, len(rotationIDs))
	for _, id := range rotationIDs {
		oa, resolvedID, ok := appCfg.AI.ResolveChannel(id)
		if !ok {
			return nil, fmt.Errorf("multi-agent worker_model_rotation_channels references unknown AI channel %q", id)
		}
		rotation = append(rotation, resolvedWorkerChannel{id: resolvedID, cfg: oa})
	}

	plans := make([]workerModelPlan, len(subs))
	cursor := 0
	for i, sub := range subs {
		base := appCfg.OpenAI
		channelID := ""
		if raw := strings.TrimSpace(sub.Channel); raw != "" {
			oa, resolvedID, ok := appCfg.AI.ResolveChannel(raw)
			if !ok {
				return nil, fmt.Errorf("sub-agent %q references unknown AI channel %q", strings.TrimSpace(sub.ID), raw)
			}
			base = oa
			channelID = resolvedID
		} else if len(rotation) > 0 {
			pick := rotation[cursor%len(rotation)]
			cursor++
			base = pick.cfg
			channelID = pick.id
		}
		plans[i] = workerModelPlan{
			Channel: channelID,
			Config:  subAgentOpenAIConfig(base, sub),
		}
	}
	return plans, nil
}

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
