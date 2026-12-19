package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCodeReviewConfigDefaultsOffAndOptsIn(t *testing.T) {
	var zero CodeReviewConfig
	if zero.Enabled {
		t.Fatal("code_review must default off")
	}

	example, err := Load(filepath.Join("..", "..", "config.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if example.CodeReview.Enabled {
		t.Fatal("config.example.yaml must ship code_review disabled")
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte("server:\n  host: 127.0.0.1\n  port: 8080\ncode_review:\n  enabled: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.CodeReview.Enabled {
		t.Fatalf("explicit code_review config not loaded: %+v", loaded.CodeReview)
	}
}
