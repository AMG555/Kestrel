package report

import (
	"testing"

	"kestrel/internal/database"
)

func TestParseCVSSVectorStrictRejectsIncompleteOrInvalidVectors(t *testing.T) {
	for _, vector := range []string{
		"",
		"CVSS:2.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",         // missing A
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P", // temporal not accepted as base
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:Z",
		"CVSS:3.1/AV:N/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
	} {
		if _, err := ParseCVSSVectorStrict(vector); err == nil {
			t.Errorf("vector %q was accepted", vector)
		}
	}
}

func TestParseCVSSVectorStrictComputesBaseScoreAndCanonicalVector(t *testing.T) {
	res, err := ParseCVSSVectorStrict("cvss:3.1/av:n/ac:l/pr:n/ui:r/s:c/c:l/i:l/a:n")
	if err != nil {
		t.Fatal(err)
	}
	if res.Score != 6.1 || res.Severity != "medium" {
		t.Fatalf("score/severity = %.1f/%s, want 6.1/medium", res.Score, res.Severity)
	}
	if res.Vector != "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N" {
		t.Fatalf("vector = %q", res.Vector)
	}
}

func TestCVSSForVulnerabilityPrefersStoredVectorOverSeverityDefault(t *testing.T) {
	// An agent recorded a high finding but supplied a medium-severity base
	// vector; the canonical report must carry the computed vector score rather
	// than replacing it with a generic severity default.
	v := &database.Vulnerability{
		Severity:   "high",
		CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
		CVSSScore:  99, // stale cached score must not win over the vector
	}
	res := CVSSForVulnerability(v)
	if res.Score != 6.1 || res.Vector != "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N" {
		t.Fatalf("result = %+v, want stored vector recomputed to 6.1", res)
	}
	doc := BuildDocument(BuildInput{
		Vulns:       []*database.Vulnerability{v},
		GeneratedAt: v.CreatedAt,
	})
	if doc.Findings[0].CVSS.Score != 6.1 {
		t.Fatalf("document CVSS = %+v, want 6.1", doc.Findings[0].CVSS)
	}

	// Without a stored vector or score, severity default still applies.
	fallback := CVSSForVulnerability(&database.Vulnerability{Severity: "critical"})
	if fallback.Score != 9.8 && fallback.Score != 10.0 && fallback.Score < 9.0 {
		t.Fatalf("severity fallback = %+v", fallback)
	}
}
