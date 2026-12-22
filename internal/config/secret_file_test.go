package config

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestEnsureJWTSecretPersistsOwnerOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("auth:\n  session_duration_hours: 12\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{}
	cfg.Auth.JWTSecret = ""
	t.Setenv("JWT_SECRET", "")
	if err := EnsureJWTSecret(path, cfg); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(cfg.Auth.JWTSecret) == "" {
		t.Fatal("JWT secret not populated")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "jwt_secret:") || !strings.Contains(string(data), cfg.Auth.JWTSecret) {
		t.Fatalf("secret not persisted: %s", data)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("config permissions = %o, want 600", info.Mode().Perm())
		}
	}
}

func TestPersistMCPAuthOwnerOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	initial := "mcp:\n  enabled: true\n  auth_header: \"\"\n  auth_header_value: \"\"\n"
	if err := os.WriteFile(path, []byte(initial), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{}
	cfg.MCP.Enabled = true
	cfg.MCP.AllowGlobalAccess = true
	if err := EnsureMCPAuth(path, cfg); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(cfg.MCP.AuthHeaderValue) == "" {
		t.Fatal("MCP auth token not generated")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), cfg.MCP.AuthHeaderValue) {
		t.Fatalf("token not persisted: %s", data)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("config permissions = %o, want 600", info.Mode().Perm())
		}
	}
}
