package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestTechFingerprintConfigDefaultsOffAndOptsIn(t *testing.T) {
	var zero TechFingerprintConfig
	if zero.Enabled {
		t.Fatal("tech_fingerprint must default off")
	}

	example, err := Load(filepath.Join("..", "..", "config.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if example.TechFingerprint.Enabled {
		t.Fatal("config.example.yaml must ship tech_fingerprint disabled")
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte("server:\n  host: 127.0.0.1\n  port: 8080\ntech_fingerprint:\n  enabled: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.TechFingerprint.Enabled {
		t.Fatalf("explicit tech_fingerprint config not loaded: %+v", loaded.TechFingerprint)
	}
}
