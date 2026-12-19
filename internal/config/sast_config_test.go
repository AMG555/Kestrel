package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSASTConfigDefaultsOffAndOptsIn(t *testing.T) {
	var zero SASTConfig
	if zero.Enabled {
		t.Fatal("sast must default off")
	}
	if got := zero.EffectiveMaxFindings(); got != 200 {
		t.Fatalf("default max findings = %d, want 200", got)
	}

	example, err := Load(filepath.Join("..", "..", "config.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if example.SAST.Enabled {
		t.Fatal("config.example.yaml must ship sast disabled")
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte("server:\n  host: 127.0.0.1\n  port: 8080\nsast:\n  enabled: true\n  root: src\n  max_findings: 9999\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.SAST.Enabled {
		t.Fatalf("explicit sast config not loaded: %+v", loaded.SAST)
	}
	if want := filepath.Join(dir, "src"); loaded.SAST.Root != want {
		t.Fatalf("relative sast.root = %q, want %q", loaded.SAST.Root, want)
	}
	if got := loaded.SAST.EffectiveMaxFindings(); got != 500 {
		t.Fatalf("clamped max findings = %d, want hard cap 500", got)
	}

	var tiny SASTConfig
	tiny.MaxFindings = 1
	if got := tiny.EffectiveMaxFindings(); got != 1 {
		t.Fatalf("low max findings = %d, want 1", got)
	}
	absRoot := filepath.Join(dir, "abs")
	absPath := filepath.Join(dir, "abs.yaml")
	if err := os.WriteFile(absPath, []byte("server:\n  host: 127.0.0.1\n  port: 8080\nsast:\n  enabled: true\n  root: "+absRoot+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	absLoaded, err := Load(absPath)
	if err != nil {
		t.Fatal(err)
	}
	if absLoaded.SAST.Root != absRoot {
		t.Fatalf("absolute sast.root rewritten: %q", absLoaded.SAST.Root)
	}
}
