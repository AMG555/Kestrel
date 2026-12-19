package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestJSAnalysisConfigDefaultsOffAndOptsIn(t *testing.T) {
	var zero JSAnalysisConfig
	if zero.Enabled {
		t.Fatal("js_analysis must default off")
	}

	example, err := Load(filepath.Join("..", "..", "config.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if example.JSAnalysis.Enabled {
		t.Fatal("config.example.yaml must ship js_analysis disabled")
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte("server:\n  host: 127.0.0.1\n  port: 8080\njs_analysis:\n  enabled: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.JSAnalysis.Enabled {
		t.Fatalf("explicit js_analysis config not loaded: %+v", loaded.JSAnalysis)
	}
}
