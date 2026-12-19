package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestTokenOptimizeConfigDefaultsOffAndOptsIn(t *testing.T) {
	var zero MultiAgentEinoMiddlewareConfig
	if zero.TokenOptimizeEnable {
		t.Fatal("token optimization must default off")
	}
	if got := zero.TokenOptimizeMinDedupBytesEffective(); got != 256 {
		t.Fatalf("default min dedup bytes = %d, want 256", got)
	}
	if got := (MultiAgentEinoMiddlewareConfig{TokenOptimizeMinDedupBytes: 8}).TokenOptimizeMinDedupBytesEffective(); got != 64 {
		t.Fatalf("clamped min dedup bytes = %d, want 64", got)
	}

	example, err := Load(filepath.Join("..", "..", "config.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if example.MultiAgent.EinoMiddleware.TokenOptimizeEnable {
		t.Fatal("config.example.yaml must ship token optimization disabled")
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte("server:\n  host: 127.0.0.1\n  port: 8080\nmulti_agent:\n  eino_middleware:\n    token_optimize_enable: true\n    token_optimize_min_dedup_bytes: 32\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	mw := loaded.MultiAgent.EinoMiddleware
	if !mw.TokenOptimizeEnable {
		t.Fatalf("explicit token_optimize_enable not loaded: %+v", mw)
	}
	if got := mw.TokenOptimizeMinDedupBytesEffective(); got != 64 {
		t.Fatalf("explicit min dedup clamped to %d, want 64", got)
	}
}
