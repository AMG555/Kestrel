package siemexport

import (
	"strings"
	"testing"
	"time"

	"kestrel/internal/database"
)

func sampleVulns() []*database.Vulnerability {
	return []*database.Vulnerability{
		{
			ID:          "v-1",
			Title:       "Reflected XSS",
			Description: "Unescaped query reflection",
			Severity:    "high",
			Type:        "CWE-79",
			Target:      "https://app.example.com/search",
			Status:      "confirmed",
			CreatedAt:   time.Unix(1700000000, 0).UTC(),
		},
		nil, // must be skipped, not panic
	}
}

func TestRenderCEF(t *testing.T) {
	out, err := RenderCEF(sampleVulns())
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	if !strings.Contains(s, "CEF:0|Kestrel|") {
		t.Fatalf("missing CEF header: %q", s)
	}
	if !strings.Contains(s, "CWE-79") {
		t.Fatalf("missing CWE signature: %q", s)
	}
	// One line per non-nil finding.
	if lines := strings.Count(strings.TrimSpace(s), "\n") + 1; lines != 1 {
		t.Fatalf("expected 1 CEF line, got %d: %q", lines, s)
	}
}

func TestRenderSTIX(t *testing.T) {
	out, err := RenderSTIX(sampleVulns(), time.Unix(1700000000, 0).UTC())
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	if !strings.Contains(s, `"type": "bundle"`) && !strings.Contains(s, `"type":"bundle"`) {
		t.Fatalf("missing STIX bundle: %q", s)
	}
	if !strings.Contains(s, "CWE-79") && !strings.Contains(s, "v-1") {
		t.Fatalf("finding not represented: %q", s)
	}
}
