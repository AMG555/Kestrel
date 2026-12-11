package report

import (
	"encoding/json"
	"strings"
	"testing"

	"kestrel/internal/database"
)

// TestGenerateSARIF_UnratedSeverityIsNotLaundered pins that a finding whose
// severity is outside the closed vocabulary is never given a fabricated band: it
// carries no security-severity score (which a consumer would bucket as Medium),
// no invented CVSS, a SARIF level of "none" rather than "warning", and an
// explicit unrated property plus an UNRATED label.
func TestGenerateSARIF_UnratedSeverityIsNotLaundered(t *testing.T) {
	vulns := []*database.Vulnerability{
		{ID: "u-1", Title: "Unrated thing", Severity: "sev:9.8", Status: "confirmed", Type: "CWE-200"},
	}

	rep := GenerateSARIF(vulns, "1.0.0")
	if len(rep.Runs) != 1 || len(rep.Runs[0].Results) != 1 {
		t.Fatalf("expected a single result, got %+v", rep.Runs)
	}
	run := rep.Runs[0]
	res := run.Results[0]

	if res.Level != "none" {
		t.Fatalf("unrated SARIF level = %q, want none (never a fabricated warning)", res.Level)
	}
	if res.Properties["severityUnrated"] != true {
		t.Fatalf("result did not mark the severity unrated: %+v", res.Properties)
	}
	if _, ok := res.Properties["cvss-score"]; ok {
		t.Fatalf("invented a CVSS score for an unrated finding: %+v", res.Properties)
	}
	if _, ok := res.Properties["cvss-vector"]; ok {
		t.Fatalf("invented a CVSS vector for an unrated finding: %+v", res.Properties)
	}
	if !strings.Contains(res.Message.Text, "[UNRATED]") {
		t.Fatalf("result message did not name the unrated severity: %q", res.Message.Text)
	}

	if len(run.Tool.Driver.Rules) != 1 {
		t.Fatalf("expected one rule, got %d", len(run.Tool.Driver.Rules))
	}
	rule := run.Tool.Driver.Rules[0]
	if _, ok := rule.Properties["security-severity"]; ok {
		t.Fatalf("emitted a security-severity for an unrated rule: %+v", rule.Properties)
	}
	if rule.Properties["kestrel-severity-unrated"] != true {
		t.Fatalf("rule not flagged unrated: %+v", rule.Properties)
	}

	// Nothing anywhere in the serialized document may assert a severity score.
	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Contains(string(raw), `"security-severity"`) {
		t.Fatalf("serialized SARIF asserts a severity score for an unrated finding:\n%s", raw)
	}
}
