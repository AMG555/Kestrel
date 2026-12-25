package agent

import (
	"strings"
	"testing"
)

func TestDefaultSingleAgentSystemPromptCarriesReportingGuidance(t *testing.T) {
	prompt := DefaultSingleAgentSystemPrompt()
	for _, want := range []string{
		"Duplicate hygiene",
		"list_vulnerabilities",
		"dedupe_findings",
		"Final summary accuracy",
		"Do not estimate HTTP request counts",
		"never claim secrets, API keys or credentials were disclosed unless the tool output actually shows them",
		"crawl_surface",
		"browser_network",
		"do not retry it repeatedly",
		"analyze_reflection_capture",
		"XSS/reflection calibration",
		"analyze_http_headers",
		"Header hardening calibration",
		"analyze_wordpress_capture",
		"WordPress surface calibration",
		"offline advisory catalog",
		"potentially_affected result does not prove vulnerability",
	} {
		if !strings.Contains(prompt, want) {
			t.Errorf("default system prompt is missing %q", want)
		}
	}
}
