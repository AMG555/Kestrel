package multiagent

import (
	"strings"
	"testing"

	"kestrel/internal/config"
)

func workerPlanTestConfig() *config.Config {
	return &config.Config{
		OpenAI: config.OpenAIConfig{
			Provider:       "openai",
			APIKey:         "primary-key",
			BaseURL:        "https://primary.example/v1",
			Model:          "primary-model",
			MaxTotalTokens: 32000,
			Reasoning:      config.OpenAIReasoningConfig{Effort: "medium"},
		},
		AI: config.AIConfig{
			DefaultChannel: "primary",
			Channels: map[string]config.AIChannelConfig{
				"primary": {
					Provider:       "openai",
					APIKey:         "primary-key",
					BaseURL:        "https://primary.example/v1",
					Model:          "primary-model",
					MaxTotalTokens: 32000,
				},
				"alpha": {
					Provider:       "openai",
					APIKey:         "alpha-key",
					BaseURL:        "https://alpha.example/v1",
					Model:          "alpha-model",
					MaxTotalTokens: 16000,
					Reasoning:      config.OpenAIReasoningConfig{Effort: "low"},
				},
				"beta": {
					Provider:       "openai",
					APIKey:         "beta-key",
					BaseURL:        "https://beta.example/v1",
					Model:          "beta-model",
					MaxTotalTokens: 24000,
				},
				"gamma": {
					Provider:       "openai",
					APIKey:         "gamma-key",
					BaseURL:        "https://gamma.example/v1",
					Model:          "gamma-model",
					MaxTotalTokens: 48000,
				},
			},
		},
	}
}

func TestResolveWorkerModelPlansDefaultInheritsPrimary(t *testing.T) {
	cfg := workerPlanTestConfig()
	ma := &config.MultiAgentConfig{
		SubAgents: []config.MultiAgentSubConfig{{ID: "recon"}, {ID: "scanner"}},
	}
	plans, err := resolveWorkerModelPlans(cfg, ma, ma.SubAgents)
	if err != nil {
		t.Fatal(err)
	}
	if len(plans) != 2 {
		t.Fatalf("plans = %d, want 2", len(plans))
	}
	for i, plan := range plans {
		if plan.Channel != "" {
			t.Fatalf("plan[%d].Channel = %q, want empty (default off)", i, plan.Channel)
		}
		if plan.Config.Model != "primary-model" || plan.Config.BaseURL != "https://primary.example/v1" || plan.Config.APIKey != "primary-key" {
			t.Fatalf("plan[%d].Config = %+v, want primary model", i, plan.Config)
		}
	}
}

func TestResolveWorkerModelPlansRotationExplicitPrecedenceAndOverrides(t *testing.T) {
	cfg := workerPlanTestConfig()
	ma := &config.MultiAgentConfig{
		WorkerModelRotationChannels: []string{" Alpha ", "", "beta", "ALPHA", "gamma"},
		SubAgents: []config.MultiAgentSubConfig{
			{ID: "first"},
			{ID: "explicit", Channel: " Gamma "},
			{ID: "second"},
			{ID: "third", Model: " override-model ", Effort: " HIGH "},
			{ID: "fourth"},
		},
	}
	plans, err := resolveWorkerModelPlans(cfg, ma, ma.SubAgents)
	if err != nil {
		t.Fatal(err)
	}
	wantChannels := []string{"alpha", "gamma", "beta", "gamma", "alpha"}
	wantModels := []string{"alpha-model", "gamma-model", "beta-model", "override-model", "alpha-model"}
	if len(plans) != len(wantChannels) {
		t.Fatalf("plans = %d, want %d", len(plans), len(wantChannels))
	}
	for i := range wantChannels {
		if plans[i].Channel != wantChannels[i] {
			t.Fatalf("plan[%d].Channel = %q, want %q", i, plans[i].Channel, wantChannels[i])
		}
		if plans[i].Config.Model != wantModels[i] {
			t.Fatalf("plan[%d].Config.Model = %q, want %q", i, plans[i].Config.Model, wantModels[i])
		}
	}
	// Explicit channel did not advance the round-robin cursor: worker 3 gets
	// beta and worker 4 gets gamma.
	if plans[1].Config.APIKey != "gamma-key" || plans[1].Config.BaseURL != "https://gamma.example/v1" {
		t.Fatalf("explicit channel plan = %+v, want gamma base", plans[1].Config)
	}
	if plans[2].Config.APIKey != "beta-key" || plans[2].Config.BaseURL != "https://beta.example/v1" {
		t.Fatalf("rotated second worker = %+v, want beta base", plans[2].Config)
	}
	if plans[3].Config.APIKey != "gamma-key" || plans[3].Config.MaxTotalTokens != 48000 {
		t.Fatalf("override did not inherit gamma base: %+v", plans[3].Config)
	}
	if plans[3].Config.Reasoning.Effort != "high" {
		t.Fatalf("effort override = %q, want high", plans[3].Config.Reasoning.Effort)
	}
	if plans[0].Config.Reasoning.Effort != "low" {
		t.Fatalf("alpha channel effort = %q, want low", plans[0].Config.Reasoning.Effort)
	}
	// Resolution must not mutate the input config.
	if cfg.OpenAI.Model != "primary-model" || cfg.AI.Channels["alpha"].Model != "alpha-model" {
		t.Fatal("plan resolution mutated config")
	}
}

func TestResolveWorkerModelPlansExplicitWithoutRotationInheritsSelectedChannel(t *testing.T) {
	cfg := workerPlanTestConfig()
	ma := &config.MultiAgentConfig{
		SubAgents: []config.MultiAgentSubConfig{{ID: "special", Channel: "alpha"}},
	}
	plans, err := resolveWorkerModelPlans(cfg, ma, ma.SubAgents)
	if err != nil {
		t.Fatal(err)
	}
	if plans[0].Channel != "alpha" || plans[0].Config.Model != "alpha-model" || plans[0].Config.APIKey != "alpha-key" {
		t.Fatalf("plan = %+v, want alpha channel", plans[0])
	}
}

func TestResolveWorkerModelPlansUnknownChannelsFailClosed(t *testing.T) {
	cfg := workerPlanTestConfig()

	t.Run("rotation entry unreachable by cursor still fails", func(t *testing.T) {
		ma := &config.MultiAgentConfig{
			WorkerModelRotationChannels: []string{"alpha", "missing"},
			SubAgents: []config.MultiAgentSubConfig{
				{ID: "explicit", Channel: "alpha"},
			},
		}
		_, err := resolveWorkerModelPlans(cfg, ma, ma.SubAgents)
		if err == nil || !strings.Contains(err.Error(), "worker_model_rotation_channels") || !strings.Contains(err.Error(), "missing") {
			t.Fatalf("err = %v, want unknown rotation channel error", err)
		}
	})

	t.Run("unknown explicit channel fails with worker id", func(t *testing.T) {
		ma := &config.MultiAgentConfig{
			SubAgents: []config.MultiAgentSubConfig{{ID: "recon", Channel: "missing"}},
		}
		_, err := resolveWorkerModelPlans(cfg, ma, ma.SubAgents)
		if err == nil || !strings.Contains(err.Error(), "recon") || !strings.Contains(err.Error(), "missing") {
			t.Fatalf("err = %v, want unknown explicit channel error naming worker", err)
		}
	})

	t.Run("rotation entry with no workers still fails", func(t *testing.T) {
		ma := &config.MultiAgentConfig{WorkerModelRotationChannels: []string{"missing"}}
		if _, err := resolveWorkerModelPlans(cfg, ma, nil); err == nil {
			t.Fatal("expected unknown rotation channel to fail closed")
		}
	})
}

func TestResolveWorkerModelPlansStrictLLMKeepsConfiguredSelection(t *testing.T) {
	cfg := workerPlanTestConfig()
	ma := &config.MultiAgentConfig{
		WorkerModelRotationChannels: []string{"alpha"},
		EinoMiddleware:              config.MultiAgentEinoMiddlewareConfig{StrictLLM: true},
		SubAgents: []config.MultiAgentSubConfig{
			{ID: "recon"},
			{ID: "special", Channel: "beta"},
		},
	}
	plans, err := resolveWorkerModelPlans(cfg, ma, ma.SubAgents)
	if err != nil {
		t.Fatal(err)
	}
	if plans[0].Channel != "alpha" || plans[0].Config.Model != "alpha-model" {
		t.Fatalf("strict mode rotation plan = %+v, want alpha", plans[0])
	}
	if plans[1].Channel != "beta" || plans[1].Config.Model != "beta-model" {
		t.Fatalf("strict mode explicit plan = %+v, want beta", plans[1])
	}
}

func TestResolveWorkerModelPlansNilInputs(t *testing.T) {
	ma := &config.MultiAgentConfig{}
	if _, err := resolveWorkerModelPlans(nil, ma, nil); err == nil {
		t.Fatal("expected nil config error")
	}
	cfg := workerPlanTestConfig()
	if _, err := resolveWorkerModelPlans(cfg, nil, nil); err == nil {
		t.Fatal("expected nil multi-agent config error")
	}
}
