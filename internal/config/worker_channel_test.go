package config

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestNormalizeAIChannelIDList(t *testing.T) {
	if got := NormalizeAIChannelIDList(nil); len(got) != 0 {
		t.Fatalf("nil list = %#v, want empty", got)
	}
	got := NormalizeAIChannelIDList([]string{" Alpha ", "", "  ", "beta_one", "ALPHA", "gamma-beta", "beta-one"})
	want := []string{"alpha", "beta-one", "gamma-beta"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("NormalizeAIChannelIDList = %#v, want %#v", got, want)
	}
}

func TestLoadNormalizesWorkerModelRotationChannels(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	initial := `ai:
  default_channel: primary
  channels:
    primary:
      provider: openai
      base_url: http://127.0.0.1/v1
      api_key: test-primary
      model: primary-model
    backup:
      provider: openai
      base_url: http://127.0.0.2/v1
      api_key: test-backup
      model: backup-model
multi_agent:
  worker_model_rotation_channels: [" Backup ", "primary", "backup", ""]
  sub_agents:
    - id: recon
      name: Recon
      instruction: Enumerate.
      channel: " Backup "
server:
  host: 127.0.0.1
  port: 8080
`
	if err := os.WriteFile(path, []byte(initial), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	want := []string{"backup", "primary"}
	if !reflect.DeepEqual(cfg.MultiAgent.WorkerModelRotationChannels, want) {
		t.Fatalf("worker_model_rotation_channels = %#v, want %#v", cfg.MultiAgent.WorkerModelRotationChannels, want)
	}
	if len(cfg.MultiAgent.SubAgents) != 1 || cfg.MultiAgent.SubAgents[0].Channel != " Backup " {
		t.Fatalf("sub-agent channel should be preserved as written for runtime trim/resolution: %+v", cfg.MultiAgent.SubAgents)
	}
}
