package report

import (
	"strings"
	"testing"
	"time"

	"kestrel/internal/database"
)

func TestSARIFVerificationProperty(t *testing.T) {
	vuln := &database.Vulnerability{ID: "v-1", Title: "SQLi", Type: "CWE-89", Severity: "high", Target: "https://app.example/item?id=1"}
	rep := GenerateSARIFReport([]*database.Vulnerability{vuln}, RunOptions{
		ToolVersion: "test",
		Verdicts:    map[string]string{"v-1": "verified"},
	})
	props := rep.Runs[0].Results[0].Properties
	if props["verification"] != "verified" {
		t.Fatalf("verification property = %v", props["verification"])
	}

	// No verdict map: property absent.
	rep2 := GenerateSARIF([]*database.Vulnerability{vuln}, "test")
	if _, ok := rep2.Runs[0].Results[0].Properties["verification"]; ok {
		t.Fatal("verification property must be absent without verdicts")
	}
}

func TestMarkdownShowsVerification(t *testing.T) {
	out := RenderMarkdownReport(MarkdownReportOptions{
		Vulns: []*database.Vulnerability{
			{ID: "v-1", Title: "SQLi", Severity: "high", Target: "https://x.example/a", Status: "confirmed"},
		},
		Verdicts:    map[string]string{"v-1": "verified"},
		GeneratedAt: time.Unix(0, 0).UTC(),
	})
	if !strings.Contains(out, "**Verification:** `VERIFIED` (non-LLM oracle)") {
		t.Fatalf("markdown missing verification line:\n%s", out)
	}

	// A finding without a verdict gets no verification line.
	out2 := RenderMarkdownReport(MarkdownReportOptions{
		Vulns:       []*database.Vulnerability{{ID: "v-2", Title: "XSS", Severity: "low"}},
		GeneratedAt: time.Unix(0, 0).UTC(),
	})
	if strings.Contains(out2, "non-LLM oracle") {
		t.Fatalf("unexpected verification line:\n%s", out2)
	}
}

func TestSARIFVerifiedOnlyLabelsAnalysisOnly(t *testing.T) {
	vulns := []*database.Vulnerability{
		{ID: "v-verified", Title: "Proven SQLi", Severity: "high", Target: "https://a.example/x"},
		{ID: "v-guess", Title: "Maybe LFI", Severity: "high", Target: "https://a.example/y"},
	}
	rep := GenerateSARIFReport(vulns, RunOptions{
		ToolVersion:  "test",
		Verdicts:     map[string]string{"v-verified": "verified", "v-guess": "inconclusive"},
		VerifiedOnly: true,
	})

	byID := map[string]map[string]interface{}{}
	for _, r := range rep.Runs[0].Results {
		byID[r.Properties["id"].(string)] = r.Properties
	}
	if _, ok := byID["v-verified"]["analysisOnly"]; ok {
		t.Fatalf("verified finding must not be analysisOnly")
	}
	if byID["v-guess"]["analysisOnly"] != true {
		t.Fatalf("unproven finding must carry analysisOnly=true, got %v", byID["v-guess"]["analysisOnly"])
	}
	if byID["v-guess"]["verification"] != "inconclusive" {
		t.Fatalf("verdict property lost: %v", byID["v-guess"]["verification"])
	}

	// Without the policy, no analysisOnly marker is emitted.
	plain := GenerateSARIFReport(vulns, RunOptions{ToolVersion: "test", Verdicts: map[string]string{"v-guess": "inconclusive"}})
	for _, r := range plain.Runs[0].Results {
		if _, ok := r.Properties["analysisOnly"]; ok {
			t.Fatalf("analysisOnly must be absent when VerifiedOnly is false")
		}
	}
}

func TestGenerateVerificationBadgeSVG(t *testing.T) {
	full := string(GenerateVerificationBadgeSVG(4, 4))
	if !strings.Contains(full, "kestrel verified") || !strings.Contains(full, "4/4") || !strings.Contains(full, "#10b981") {
		t.Fatalf("full verification badge wrong: %s", full)
	}

	partial := string(GenerateVerificationBadgeSVG(2, 5))
	if !strings.Contains(partial, "2/5") || !strings.Contains(partial, "#eab308") {
		t.Fatalf("partial badge wrong: %s", partial)
	}

	none := string(GenerateVerificationBadgeSVG(0, 3))
	if !strings.Contains(none, "0/3") || strings.Contains(none, "#10b981") {
		t.Fatalf("none badge must not be green: %s", none)
	}
}
