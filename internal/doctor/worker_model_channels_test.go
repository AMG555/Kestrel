package doctor

import (
	"strings"
	"testing"

	"kestrel/internal/config"
)

func TestCheckWorkerModelChannels(t *testing.T) {
	t.Parallel()

	if res := checkWorkerModelChannels(nil); res.Status != StatusOK {
		t.Fatalf("nil config status = %s, want OK", res.Status)
	}
	off := &config.Config{}
	if res := checkWorkerModelChannels(off); res.Status != StatusOK || !strings.Contains(res.Details, "off") {
		t.Fatalf("default off = %+v", res)
	}
	cfg := &config.Config{
		AI: config.AIConfig{Channels: map[string]config.AIChannelConfig{
			"alpha": {Model: "model-a"},
			"beta":  {Model: "model-b"},
		}},
		MultiAgent: config.MultiAgentConfig{
			WorkerModelRotationChannels: []string{" Alpha ", "beta"},
			SubAgents: []config.MultiAgentSubConfig{
				{ID: "recon", Channel: "beta"},
			},
		},
	}
	res := checkWorkerModelChannels(cfg)
	if res.Status != StatusOK || !strings.Contains(res.Details, "3 worker channel reference(s) resolved") {
		t.Fatalf("resolved references = %+v", res)
	}

	cfg.MultiAgent.WorkerModelRotationChannels = []string{"alpha", "missing-rot"}
	res = checkWorkerModelChannels(cfg)
	if res.Status != StatusWarn {
		t.Fatalf("unknown rotation status = %s, want WARN: %+v", res.Status, res)
	}
	if !strings.Contains(res.Details, "worker_model_rotation_channels") || !strings.Contains(res.Details, "missing-rot") {
		t.Fatalf("warning details = %q", res.Details)
	}
	if res.Remediation == "" {
		t.Fatal("warning must carry remediation")
	}

	cfg.MultiAgent.WorkerModelRotationChannels = []string{"alpha"}
	cfg.MultiAgent.SubAgents = []config.MultiAgentSubConfig{{ID: "recon", Channel: "missing-explicit"}}
	res = checkWorkerModelChannels(cfg)
	if res.Status != StatusWarn || !strings.Contains(res.Details, "sub_agents[recon].channel") || !strings.Contains(res.Details, "missing-explicit") {
		t.Fatalf("unknown explicit warning = %+v", res)
	}
}
