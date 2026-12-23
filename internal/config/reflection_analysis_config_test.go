package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReflectionAnalysisConfigDefaultsOffAndOptsIn(t *testing.T) {
	var zero ReflectionAnalysisConfig
	if zero.Enabled {
		t.Fatal("reflection_analysis must default off")
	}

	example, err := Load(filepath.Join("..", "..", "config.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if example.ReflectionAnalysis.Enabled {
		t.Fatal("config.example.yaml must ship reflection_analysis disabled")
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte("server:\n  host: 127.0.0.1\n  port: 8080\nreflection_analysis:\n  enabled: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.ReflectionAnalysis.Enabled {
		t.Fatalf("explicit reflection_analysis config not loaded: %+v", loaded.ReflectionAnalysis)
	}
}
