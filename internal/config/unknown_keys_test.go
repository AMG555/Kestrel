package config

import (
	"path/filepath"
	"testing"
)

func TestUnknownKeysFromBytesDetectsTypoAndNesting(t *testing.T) {
	t.Parallel()
	doc := []byte(`server:
  host: 127.0.0.1
security:
  enforce_command_guard: true
  egress_noise_profiles: quiet
unknown_top: 1
agent:
  tool:
    max_iterations: 5
`)
	got, err := UnknownKeysFromBytes(doc)
	if err != nil {
		t.Fatalf("UnknownKeysFromBytes: %v", err)
	}
	want := map[string]bool{
		"security.egress_noise_profiles": true,
		"unknown_top":                    true,
		"agent.tool":                     true,
	}
	if len(got) != len(want) {
		t.Fatalf("unknown keys = %v, want %v", got, want)
	}
	for _, k := range got {
		if !want[k] {
			t.Fatalf("unexpected unknown key %q (all: %v)", k, got)
		}
	}
}

func TestUnknownKeysAllowsDynamicMapValues(t *testing.T) {
	t.Parallel()
	// ai.channels is a map, so any channel id is fine; the *value* is checked.
	doc := []byte(`ai:
  channels:
    my-channel:
      provider: claude
      bogus_field: 1
`)
	got, err := UnknownKeysFromBytes(doc)
	if err != nil {
		t.Fatalf("UnknownKeysFromBytes: %v", err)
	}
	if len(got) != 1 || got[0] != "ai.channels.my-channel.bogus_field" {
		t.Fatalf("unknown keys = %v, want [ai.channels.my-channel.bogus_field]", got)
	}
}

func TestUnknownKeysEmptyAndMalformed(t *testing.T) {
	t.Parallel()
	if got, err := UnknownKeysFromBytes(nil); err != nil || len(got) != 0 {
		t.Fatalf("empty doc = %v, %v; want no keys, no error", got, err)
	}
	if _, err := UnknownKeysFromBytes([]byte("server: [unclosed")); err == nil {
		t.Fatal("malformed YAML should return an error")
	}
}

// The shipped example is the reference config: a new key there without a struct
// field is a documentation bug, and any false positive in the walker shows up
// here as an unknown key.
func TestUnknownKeysExampleConfigIsClean(t *testing.T) {
	t.Parallel()
	path := filepath.Join("..", "..", "config.example.yaml")
	got, err := UnknownKeys(path)
	if err != nil {
		t.Fatalf("UnknownKeys(%s): %v", path, err)
	}
	if len(got) != 0 {
		t.Fatalf("config.example.yaml has keys with no struct field: %v", got)
	}
}
