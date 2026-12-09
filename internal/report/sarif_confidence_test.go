package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"kestrel/internal/database"
)

// TestSARIFConfidenceProperty verifies the analysis-only confidence surfaces as
// a SARIF result property, and is omitted entirely when unspecified so outputs
// stay clean for findings that carry no self-assessment.
func TestSARIFConfidenceProperty(t *testing.T) {
	vulns := []*database.Vulnerability{
		{
			ID:         "vuln-conf",
			Title:      "Reflected XSS",
			Severity:   "high",
			Type:       "CWE-79",
			Target:     "https://api.target.com/search",
			Confidence: "low",
			CreatedAt:  time.Now(),
		},
		{
			ID:        "vuln-noconf",
			Title:     "Header Missing",
			Severity:  "low",
			Type:      "CWE-693",
			Target:    "https://api.target.com/",
			CreatedAt: time.Now(),
		},
	}

	report := GenerateSARIF(vulns, "2.0.0")
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	s := string(raw)

	if !strings.Contains(s, `"confidence":"low"`) {
		t.Fatalf("expected confidence property in SARIF output:\n%s", s)
	}

	// The second finding has no confidence; make sure it did not inherit one.
	run := report.Runs[0]
	for _, r := range run.Results {
		if strings.Contains(r.Message.Text, "Header Missing") {
			if _, ok := r.Properties["confidence"]; ok {
				t.Fatalf("finding without confidence should omit the property: %#v", r.Properties)
			}
		}
	}
}
