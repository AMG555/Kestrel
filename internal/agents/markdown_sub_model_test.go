package agents

import (
	"strings"
	"testing"

	"kestrel/internal/config"
)

func TestSubAgentMarkdown_ModelEffortRoundTrip(t *testing.T) {
	sub := config.MultiAgentSubConfig{
		ID:          "recon",
		Name:        "Recon",
		Description: "Reconnaissance specialist",
		Instruction: "Enumerate the target surface.",
		Model:       "gpt-4o-mini",
		Effort:      "low",
		RoleTools:   []string{"exec", "http_request"},
	}

	data, err := BuildMarkdownFile(sub)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "model: gpt-4o-mini") || !strings.Contains(string(data), "effort: low") {
		t.Fatalf("front matter missing model/effort:\n%s", data)
	}

	got, err := ParseMarkdownSubAgent("recon.md", string(data))
	if err != nil {
		t.Fatal(err)
	}
	if got.Model != "gpt-4o-mini" {
		t.Fatalf("model did not round-trip: %q", got.Model)
	}
	if got.Effort != "low" {
		t.Fatalf("effort did not round-trip: %q", got.Effort)
	}
	if len(got.RoleTools) != 2 {
		t.Fatalf("tools did not round-trip: %v", got.RoleTools)
	}
}

func TestSubAgentMarkdown_NoModelOmitsFields(t *testing.T) {
	data, err := BuildMarkdownFile(config.MultiAgentSubConfig{ID: "x", Name: "X", Instruction: "y"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "model:") || strings.Contains(string(data), "effort:") {
		t.Fatalf("empty overrides should be omitted from front matter:\n%s", data)
	}
}
