package report

import (
	"strings"
	"testing"
	"time"

	"kestrel/internal/artifact"
	"kestrel/internal/database"
)

func TestProofStrengthOf(t *testing.T) {
	cases := []struct {
		name      string
		verdict   string
		artifacts []EvidenceArtifact
		level     string
		captures  int
		discount  int
	}{
		{"no artifact, no oracle", "", nil, ProofReported, 0, 0},
		{"one matching capture", "", []EvidenceArtifact{{SHA256: "abc", Verified: true}}, ProofCaptured, 1, 0},
		{"two captures one discounted", "", []EvidenceArtifact{
			{SHA256: "abc", Verified: true},
			{SHA256: "def", Verified: true},
			{SHA256: "ghi", Verified: false},
		}, ProofCaptured, 2, 1},
		{"artifact without a hash is not a capture", "", []EvidenceArtifact{{Verified: true}}, ProofReported, 0, 1},
		{"tampered artifact only", "", []EvidenceArtifact{{SHA256: "abc", Verified: false}}, ProofReported, 0, 1},
		{"oracle verified beats capture", "verified", []EvidenceArtifact{{SHA256: "abc", Verified: true}}, ProofVerified, 1, 0},
		{"oracle verified with no artifact", "VERIFIED ", nil, ProofVerified, 0, 0},
		{"other verdicts do not promote", "inconclusive", []EvidenceArtifact{{SHA256: "abc", Verified: true}}, ProofCaptured, 1, 0},
		{"refuted is not verified", "refuted", nil, ProofReported, 0, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ProofStrengthOf(tc.verdict, tc.artifacts)
			if got.Level != tc.level {
				t.Fatalf("level = %q, want %q", got.Level, tc.level)
			}
			if got.Captures != tc.captures {
				t.Fatalf("captures = %d, want %d", got.Captures, tc.captures)
			}
			if got.Discounted != tc.discount {
				t.Fatalf("discounted = %d, want %d", got.Discounted, tc.discount)
			}
		})
	}
}

func TestDocumentCarriesProofStrength(t *testing.T) {
	vuln := &database.Vulnerability{
		ID:       "v-proof",
		Title:    "SQL injection in category filter",
		Type:     "CWE-89",
		Severity: "high",
		Target:   "https://app.example/catalog?category=Gin",
	}
	doc := BuildDocument(BuildInput{
		Vulns:    []*database.Vulnerability{vuln},
		Verdicts: map[string]string{"v-proof": "verified"},
		Evidence: map[string][]*database.FindingEvidence{
			"v-proof": {
				{ID: "e-1", Kind: "http", Role: "proof", Content: "HTTP/1.1 200 OK\n\nall 18 products", SHA256: artifact.Hash("HTTP/1.1 200 OK\n\nall 18 products"), Size: 34},
			},
		},
		Now: time.Unix(0, 0).UTC(),
	})
	if len(doc.Findings) != 1 {
		t.Fatalf("findings = %d, want 1", len(doc.Findings))
	}
	proof := doc.Findings[0].Proof
	if proof == nil || proof.Level != ProofVerified {
		t.Fatalf("proof = %+v, want verified", proof)
	}
	if proof.Captures != 1 {
		t.Fatalf("captures = %d, want 1", proof.Captures)
	}
}

func TestMarkdownRendersProofStrength(t *testing.T) {
	base := MarkdownReportOptions{GeneratedAt: time.Unix(0, 0).UTC(), Now: time.Unix(0, 0).UTC()}

	reported := base
	reported.Vulns = []*database.Vulnerability{{ID: "v-1", Title: "Lead", Severity: "medium"}}
	out := RenderMarkdownReport(reported)
	if !strings.Contains(out, "**Proof:** `REPORTED`") {
		t.Fatalf("missing reported proof line:\n%s", out)
	}

	verified := base
	verified.Vulns = []*database.Vulnerability{{ID: "v-2", Title: "Proven", Severity: "high"}}
	verified.Verdicts = map[string]string{"v-2": "verified"}
	out = RenderMarkdownReport(verified)
	if !strings.Contains(out, "**Proof:** `VERIFIED`") {
		t.Fatalf("missing verified proof line:\n%s", out)
	}
	if !strings.Contains(out, "non-LLM oracle re-ran the finding") {
		t.Fatalf("verified proof line does not explain itself:\n%s", out)
	}
}

func TestSARIFRendersProofStrength(t *testing.T) {
	vuln := &database.Vulnerability{ID: "v-3", Title: "Lead", Severity: "medium", Target: "https://x.example/a"}
	rep := GenerateSARIFReport([]*database.Vulnerability{vuln}, RunOptions{ToolVersion: "test"})
	props := rep.Runs[0].Results[0].Properties
	if props["proof"] != ProofReported {
		t.Fatalf("proof property = %v, want %q", props["proof"], ProofReported)
	}
	if _, ok := props["proofArtifacts"]; ok {
		t.Fatal("proofArtifacts must be absent when nothing was captured")
	}
}
