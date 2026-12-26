package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCompaniesConfigDefaultsOffAndBounds(t *testing.T) {
	var zero CompaniesConfig
	if zero.InventorySyncEnabled {
		t.Fatal("company inventory sync must default off")
	}
	if zero.SyncConnectors.Enabled {
		t.Fatal("company sync connectors must default off")
	}
	if got := zero.EffectiveMaxSyncBytes(); got != 1024*1024 {
		t.Fatalf("default max sync bytes = %d", got)
	}
	if got := zero.EffectiveMaxSyncAssets(); got != 1000 {
		t.Fatalf("default max sync assets = %d", got)
	}
	if got := zero.EffectiveMaxSyncProjects(); got != 100 {
		t.Fatalf("default max sync projects = %d", got)
	}

	example, err := Load(filepath.Join("..", "..", "config.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if example.Companies.InventorySyncEnabled {
		t.Fatal("shipped example config must keep company inventory sync disabled")
	}
	if example.Companies.SyncConnectors.Enabled || len(example.Companies.SyncConnectors.Connectors) != 0 {
		t.Fatal("shipped example config must keep company sync connectors disabled and empty")
	}
}

func TestCompaniesConfigSyncConnectorsResolveAndValidate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	doc := []string{
		"companies:",
		"  sync_connectors:",
		"    enabled: true",
		"    allow_private: true",
		"    timeout_seconds: 30",
		"    max_response_bytes: 2048",
		"    connectors:",
		"      cmdb:",
		"        url: https://cmdb.example.test/export",
		"        token_env: CMDB_TOKEN",
		"        ca_file: certs/cmdb-ca.pem",
		"",
	}
	if err := os.WriteFile(path, []byte(joinLines(doc)), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	connector := cfg.Companies.SyncConnectors.Connectors["cmdb"]
	if !cfg.Companies.SyncConnectors.Enabled || !cfg.Companies.SyncConnectors.AllowPrivate {
		t.Fatal("connector settings were not loaded")
	}
	wantCA := filepath.Join(dir, "certs", "cmdb-ca.pem")
	if connector.CAFile != wantCA {
		t.Fatalf("ca_file = %q, want %q", connector.CAFile, wantCA)
	}
	if cfg.Companies.SyncConnectors.EffectiveTimeout().Seconds() != 30 {
		t.Fatalf("timeout = %v", cfg.Companies.SyncConnectors.EffectiveTimeout())
	}
	if cfg.Companies.SyncConnectors.EffectiveMaxResponseBytes() != 2048 {
		t.Fatalf("max response bytes = %d", cfg.Companies.SyncConnectors.EffectiveMaxResponseBytes())
	}

	// A malformed connector definition fails config load even while disabled.
	badPath := filepath.Join(dir, "bad.yaml")
	badDoc := []string{
		"companies:",
		"  sync_connectors:",
		"    connectors:",
		"      cmdb:",
		"        url: http://cmdb.internal/export",
		"",
	}
	if err := os.WriteFile(badPath, []byte(joinLines(badDoc)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(badPath); err == nil {
		t.Fatal("Load accepted insecure connector URL while disabled")
	}
}

func TestCompaniesConfigLoadsOptInAndClampsBounds(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	doc := []string{
		"server:",
		"  host: 127.0.0.1",
		"  port: 8080",
		"companies:",
		"  inventory_sync_enabled: true",
		"  max_sync_bytes: 999999999",
		"  max_sync_assets: 999999",
		"  max_sync_projects: 999999",
		"",
	}
	if err := os.WriteFile(path, []byte(joinLines(doc)), 0644); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.Companies.InventorySyncEnabled {
		t.Fatal("explicit inventory_sync_enabled=true was not loaded")
	}
	if cfg.Companies.EffectiveMaxSyncBytes() != 4*1024*1024 {
		t.Fatalf("clamped max sync bytes = %d", cfg.Companies.EffectiveMaxSyncBytes())
	}
	if cfg.Companies.EffectiveMaxSyncAssets() != 5000 {
		t.Fatalf("clamped max sync assets = %d", cfg.Companies.EffectiveMaxSyncAssets())
	}
	if cfg.Companies.EffectiveMaxSyncProjects() != 500 {
		t.Fatalf("clamped max sync projects = %d", cfg.Companies.EffectiveMaxSyncProjects())
	}
	// Tiny values clamp up to safe minimums rather than disabling bounds.
	small := CompaniesConfig{MaxSyncBytes: 1, MaxSyncAssets: -1, MaxSyncProjects: 1}
	if small.EffectiveMaxSyncBytes() != 1024 || small.EffectiveMaxSyncAssets() != 1000 || small.EffectiveMaxSyncProjects() != 1 {
		t.Fatalf("small bounds = bytes %d assets %d projects %d", small.EffectiveMaxSyncBytes(), small.EffectiveMaxSyncAssets(), small.EffectiveMaxSyncProjects())
	}
}

func joinLines(lines []string) string {
	out := ""
	for _, line := range lines {
		out += line + "\n"
	}
	return out
}
