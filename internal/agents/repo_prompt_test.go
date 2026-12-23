package agents

import (
	"os"
	"strings"
	"testing"
)

// TestShippedMarkdownPromptsCarryReportingDiscipline guards the prompts that
// drive deep, plan_execute and supervisor runs. The single-agent system prompt
// is tested separately; multi-agent runs use these files and previously missed
// the same duplicate, metrics and sensitive-data guidance.
func TestShippedMarkdownPromptsCarryReportingDiscipline(t *testing.T) {
	files := []string{
		"orchestrator.md",
		"orchestrator-plan-execute.md",
		"orchestrator-supervisor.md",
		"reporting-remediation.md",
	}
	for _, name := range files {
		body, err := os.ReadFile("../../agents/" + name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		s := string(body)
		if !strings.Contains(s, "list_vulnerabilities") || !strings.Contains(s, "dedupe_findings") {
			t.Errorf("%s does not require list_vulnerabilities/dedupe_findings hygiene", name)
		}
		if !strings.Contains(s, "Do not estimate HTTP request counts") {
			t.Errorf("%s does not forbid estimated request/time metrics", name)
		}
		if !strings.Contains(s, "public identifier") || !strings.Contains(s, "API keys") {
			t.Errorf("%s does not distinguish public identifiers from secrets", name)
		}
		if !strings.Contains(s, "browser_open") || !strings.Contains(s, "direct HTTP") {
			t.Errorf("%s does not cover browser timeout fallback", name)
		}
	}
	for _, name := range []string{"penetration.md", "recon.md"} {
		body, err := os.ReadFile("../../agents/" + name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		s := string(body)
		if !strings.Contains(s, "list_vulnerabilities") && name == "penetration.md" {
			t.Errorf("%s does not mention duplicate hygiene", name)
		}
		if !strings.Contains(s, "public identifier") || !strings.Contains(s, "direct HTTP") {
			t.Errorf("%s does not carry discovery/sensitive-data guidance", name)
		}
	}
}
