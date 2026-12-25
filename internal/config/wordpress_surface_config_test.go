package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWordPressSurfaceConfigDefaultsOffAndOptsIn(t *testing.T) {
	var zero WordPressSurfaceConfig
	if zero.Enabled {
		t.Fatal("wordpress_surface must default off")
	}

	example, err := Load(filepath.Join("..", "..", "config.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if example.WordPressSurface.Enabled {
		t.Fatal("config.example.yaml must ship wordpress_surface disabled")
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte("server:\n  host: 127.0.0.1\n  port: 8080\nwordpress_surface:\n  enabled: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.WordPressSurface.Enabled {
		t.Fatalf("explicit wordpress_surface config not loaded: %+v", loaded.WordPressSurface)
	}
}
