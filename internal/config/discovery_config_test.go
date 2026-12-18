package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDiscoveryConfigDefaultsOffAndClamps(t *testing.T) {
	var zero DiscoveryConfig
	if zero.Enabled || zero.AllowPrivate {
		t.Fatal("discovery must default off and must not allow private targets by default")
	}
	if got := zero.EffectiveMaxPages(); got != 25 {
		t.Fatalf("default max_pages = %d", got)
	}
	if got := zero.EffectiveMaxDepth(); got != 2 {
		t.Fatalf("default max_depth = %d", got)
	}
	if got := zero.EffectiveMaxBodyBytes(); got != 256*1024 {
		t.Fatalf("default max_body_bytes = %d", got)
	}
	if got := zero.EffectiveTimeoutSeconds(); got != 10 {
		t.Fatalf("default timeout_seconds = %d", got)
	}
	if got := zero.EffectiveMaxDurationSeconds(); got != 60 {
		t.Fatalf("default max_duration_seconds = %d", got)
	}

	high := DiscoveryConfig{MaxPages: 9999, MaxDepth: 99, MaxBodyBytes: 99 * 1024 * 1024, TimeoutSeconds: 999, MaxDurationSeconds: 9999}
	if high.EffectiveMaxPages() != 200 || high.EffectiveMaxDepth() != 5 || high.EffectiveMaxBodyBytes() != 2*1024*1024 ||
		high.EffectiveTimeoutSeconds() != 60 || high.EffectiveMaxDurationSeconds() != 300 {
		t.Fatalf("high caps not clamped: %+v", high)
	}
	low := DiscoveryConfig{MaxPages: -1, MaxDepth: -1, MaxBodyBytes: 10, TimeoutSeconds: -2, MaxDurationSeconds: -3}
	if low.EffectiveMaxPages() != 25 || low.EffectiveMaxDepth() != 2 || low.EffectiveMaxBodyBytes() != 1024 ||
		low.EffectiveTimeoutSeconds() != 10 || low.EffectiveMaxDurationSeconds() != 60 {
		t.Fatalf("low/default values not bounded: %+v", low)
	}

	example, err := Load(filepath.Join("..", "..", "config.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if example.Discovery.Enabled || example.Discovery.AllowPrivate {
		t.Fatal("config.example.yaml must ship discovery disabled with allow_private false")
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte(`server:
  host: 127.0.0.1
  port: 8080
discovery:
  enabled: true
  max_pages: 40
  max_depth: 3
  max_body_bytes: 10000
  timeout_seconds: 7
  max_duration_seconds: 90
  allow_private: true
`), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	d := loaded.Discovery
	if !d.Enabled || !d.AllowPrivate || d.MaxPages != 40 || d.MaxDepth != 3 || d.MaxBodyBytes != 10000 ||
		d.TimeoutSeconds != 7 || d.MaxDurationSeconds != 90 {
		t.Fatalf("explicit discovery config not loaded: %+v", d)
	}
}
