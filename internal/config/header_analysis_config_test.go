package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestHeaderAnalysisConfigDefaultsOffAndOptsIn(t *testing.T) {
	var zero HeaderAnalysisConfig
	if zero.Enabled {
		t.Fatal("header_analysis must default off")
	}

	example, err := Load(filepath.Join("..", "..", "config.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if example.HeaderAnalysis.Enabled {
		t.Fatal("config.example.yaml must ship header_analysis disabled")
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte("server:\n  host: 127.0.0.1\n  port: 8080\nheader_analysis:\n  enabled: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.HeaderAnalysis.Enabled {
		t.Fatalf("explicit header_analysis config not loaded: %+v", loaded.HeaderAnalysis)
	}
}
