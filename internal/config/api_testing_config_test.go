package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAPITestingConfigDefaultsOffAndOptsIn(t *testing.T) {
	var zero APITestingConfig
	if zero.Enabled {
		t.Fatal("api_testing must default off")
	}
	if got := zero.EffectiveMaxSpecBytes(); got != 1<<20 {
		t.Fatalf("default max spec bytes = %d, want 1 MiB", got)
	}
	if got := zero.EffectiveMaxOperations(); got != 500 {
		t.Fatalf("default max operations = %d, want 500", got)
	}
	if got := (APITestingConfig{MaxSpecBytes: 1}).EffectiveMaxSpecBytes(); got != 1024 {
		t.Fatalf("min max spec bytes = %d, want 1024", got)
	}
	if got := (APITestingConfig{MaxSpecBytes: 1 << 30}).EffectiveMaxSpecBytes(); got != 4<<20 {
		t.Fatalf("max spec bytes clamp = %d, want 4 MiB", got)
	}
	if got := (APITestingConfig{MaxOperations: 1 << 20}).EffectiveMaxOperations(); got != 1000 {
		t.Fatalf("max operations clamp = %d, want 1000", got)
	}
	if got := (APITestingConfig{MaxOperations: -3}).EffectiveMaxOperations(); got != 500 {
		t.Fatalf("negative max operations = %d, want default 500", got)
	}

	example, err := Load(filepath.Join("..", "..", "config.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if example.APITesting.Enabled {
		t.Fatal("config.example.yaml must ship api_testing disabled")
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte("server:\n  host: 127.0.0.1\n  port: 8080\napi_testing:\n  enabled: true\n  max_spec_bytes: 2048\n  max_operations: 7\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.APITesting.Enabled || loaded.APITesting.EffectiveMaxSpecBytes() != 2048 || loaded.APITesting.EffectiveMaxOperations() != 7 {
		t.Fatalf("explicit api_testing config not loaded: %+v", loaded.APITesting)
	}
}
