package demo

import (
	"strings"
	"testing"

	"kestrel/internal/config"
)

func TestConfigureChannel(t *testing.T) {
	cfg := &config.Config{}
	if err := ConfigureChannel(cfg, "demo", "https://inference.example/v1", "model-x", "secret-key"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	ch, ok := cfg.AI.Channels["demo"]
	if !ok {
		t.Fatal("channel was not installed")
	}
	if ch.Model != "model-x" || ch.BaseURL != "https://inference.example/v1" || ch.APIKey != "secret-key" {
		t.Fatalf("channel not stored as given: %+v", ch)
	}
	if cfg.AI.DefaultChannel != "demo" {
		t.Fatalf("default channel = %q, want demo", cfg.AI.DefaultChannel)
	}
	if cfg.OpenAI.Model != "model-x" {
		t.Fatalf("default OpenAI block = %q, want the demo model", cfg.OpenAI.Model)
	}

	// A channel without a key would run on whatever the operator's config
	// happens to contain, which is the leak this exists to prevent.
	if err := ConfigureChannel(&config.Config{}, "demo", "https://inference.example/v1", "model-x", "  "); err == nil {
		t.Fatal("an empty key was accepted")
	}
	if err := ConfigureChannel(&config.Config{}, "demo", "not a url", "model-x", "k"); err == nil || !strings.Contains(err.Error(), "base URL") {
		t.Fatalf("bad base URL error = %v", err)
	}
}
