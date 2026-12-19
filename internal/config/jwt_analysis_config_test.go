package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestJWTAnalysisConfigDefaultsOffAndOptsIn(t *testing.T) {
	var zero JWTAnalysisConfig
	if zero.Enabled {
		t.Fatal("jwt_analysis must default off")
	}

	example, err := Load(filepath.Join("..", "..", "config.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if example.JWTAnalysis.Enabled {
		t.Fatal("config.example.yaml must ship jwt_analysis disabled")
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte("server:\n  host: 127.0.0.1\n  port: 8080\njwt_analysis:\n  enabled: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.JWTAnalysis.Enabled {
		t.Fatalf("explicit jwt_analysis config not loaded: %+v", loaded.JWTAnalysis)
	}
}
