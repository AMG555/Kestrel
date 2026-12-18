package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestTestCoverageConfigDefaultsOffAndOptsIn(t *testing.T) {
	var zero TestCoverageConfig
	if zero.Enabled {
		t.Fatal("test_coverage must default off")
	}
	cfg, err := Load(filepath.Join("..", "..", "config.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TestCoverage.Enabled {
		t.Fatal("config.example.yaml must ship test_coverage disabled")
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte("server:\n  host: 127.0.0.1\n  port: 8080\ntest_coverage:\n  enabled: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.TestCoverage.Enabled {
		t.Fatal("explicit test_coverage.enabled=true was not loaded")
	}
}
