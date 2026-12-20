package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kestrel/internal/interception"
)

func TestInterceptionConfigDefaultsOffAndExampleSafe(t *testing.T) {
	var zero interception.Config
	if zero.Enabled || zero.Turbo.Enabled {
		t.Fatal("interception must default off")
	}
	example, err := Load(filepath.Join("..", "..", "config.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if example.Interception.Enabled || example.Interception.Turbo.Enabled {
		t.Fatal("config.example.yaml must ship interception disabled and turbo off")
	}
	if len(example.Interception.Rules) != 0 {
		t.Fatalf("config.example.yaml must not ship active rules: %+v", example.Interception.Rules)
	}
}

func TestInterceptionConfigLoadsRulesAndRejectsMalformedEvenDisabled(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	content := `server:
  host: 127.0.0.1
  port: 8080
interception:
  enabled: true
  turbo:
    enabled: true
    default_ttl_seconds: 60
    max_ttl_seconds: 600
  rules:
    - name: allow-browser
      action: allow
      tool: browser_*
      reason: read-only browsing
    - name: deny-metadata
      action: deny
      tool: http_request
      arguments_regex: '(?i)(169\.254\.169\.254|metadata\.google)'
      arguments_contains:
        - metadata
      argv_prefix:
        - curl
        - --target
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !loaded.Interception.Enabled || !loaded.Interception.Turbo.Enabled {
		t.Fatalf("interception not loaded: %+v", loaded.Interception)
	}
	if loaded.Interception.Turbo.DefaultTTLSeconds != 60 || loaded.Interception.Turbo.MaxTTLSeconds != 600 {
		t.Fatalf("turbo config = %+v", loaded.Interception.Turbo)
	}
	if len(loaded.Interception.Rules) != 2 || loaded.Interception.Rules[1].Name != "deny-metadata" {
		t.Fatalf("rules = %+v", loaded.Interception.Rules)
	}
	if len(loaded.Interception.Rules[1].ArgvPrefix) != 2 || len(loaded.Interception.Rules[1].ArgumentsContains) != 1 {
		t.Fatalf("rule conditions = %+v", loaded.Interception.Rules[1])
	}

	badCases := map[string]string{
		"duplicate rule": "enabled: false\nrules:\n  - name: dup\n    action: allow\n    tool: x\n  - name: DUP\n    action: deny\n    tool: y\n",
		"bad action":     "enabled: false\nrules:\n  - name: a\n    action: audit\n    tool: x\n",
		"bad regex":      "enabled: false\nrules:\n  - name: a\n    action: allow\n    tool: x\n    arguments_regex: '('\n",
		"bad ttl":        "enabled: false\nturbo:\n  default_ttl_seconds: 900\n  max_ttl_seconds: 60\n",
		"hard cap ttl":   "enabled: false\nturbo:\n  max_ttl_seconds: 86401\n",
	}
	for name, block := range badCases {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(dir, strings.ReplaceAll(name, " ", "-")+".yaml")
			if err := os.WriteFile(p, []byte("server:\n  host: 127.0.0.1\n  port: 8080\ninterception:\n  "+strings.ReplaceAll(block, "\n", "\n  ")), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := Load(p); err == nil || !strings.Contains(err.Error(), "interception config is invalid") {
				t.Fatalf("Load malformed interception = %v", err)
			}
		})
	}
}
