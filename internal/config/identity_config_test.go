package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestIdentityTestingConfigDefaultsOffAndClamps(t *testing.T) {
	var zero IdentityTestingConfig
	if zero.Enabled || zero.AllowPrivate {
		t.Fatal("identity_testing must default off and must not allow private targets by default")
	}
	if got := zero.EffectiveMaxBodyBytes(); got != 64*1024 {
		t.Fatalf("default max_body_bytes = %d", got)
	}
	if got := zero.EffectiveTimeoutSeconds(); got != 10 {
		t.Fatalf("default timeout_seconds = %d", got)
	}
	high := IdentityTestingConfig{MaxBodyBytes: 99 * 1024 * 1024, TimeoutSeconds: 999}
	if high.EffectiveMaxBodyBytes() != 512*1024 || high.EffectiveTimeoutSeconds() != 60 {
		t.Fatalf("high caps not clamped: %+v", high)
	}
	low := IdentityTestingConfig{MaxBodyBytes: 10, TimeoutSeconds: -2}
	if low.EffectiveMaxBodyBytes() != 1024 || low.EffectiveTimeoutSeconds() != 10 {
		t.Fatalf("low/default values not bounded: %+v", low)
	}

	example, err := Load(filepath.Join("..", "..", "config.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if example.IdentityTesting.Enabled || example.IdentityTesting.AllowPrivate {
		t.Fatal("config.example.yaml must ship identity_testing disabled with allow_private false")
	}
	if len(example.IdentityTesting.Profiles) != 0 {
		t.Fatalf("config.example.yaml must not define active identity profiles: %+v", example.IdentityTesting.Profiles)
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte(`server:
  host: 127.0.0.1
  port: 8080
identity_testing:
  enabled: true
  allow_private: true
  max_body_bytes: 10000
  timeout_seconds: 7
  profiles:
    admin:
      session_file: sessions/admin.json
    api:
      headers:
        Authorization: "Bearer ${KESTREL_IDENTITY_TEST_TOKEN}"
`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KESTREL_IDENTITY_TEST_TOKEN", "resolved-token")
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	it := loaded.IdentityTesting
	if !it.Enabled || !it.AllowPrivate || it.MaxBodyBytes != 10000 || it.TimeoutSeconds != 7 {
		t.Fatalf("explicit identity_testing config not loaded: %+v", it)
	}
	if got, want := it.Profiles["admin"].SessionFile, filepath.Join(dir, "sessions", "admin.json"); got != want {
		t.Fatalf("relative session_file = %q, want %q", got, want)
	}
	if got := it.Profiles["api"].Headers["Authorization"]; got != "Bearer resolved-token" {
		t.Fatalf("expanded Authorization header = %q", got)
	}
}
