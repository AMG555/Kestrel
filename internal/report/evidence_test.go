package report

import (
	"strings"
	"testing"

	"kestrel/internal/artifact"
	"kestrel/internal/database"
)

func evidenceRef(id, content string) *database.FindingEvidence {
	return &database.FindingEvidence{
		ID:              id,
		VulnerabilityID: "v1",
		Kind:            "http_request",
		Role:            "proof",
		Origin:          "agent_reported",
		Content:         content,
		SHA256:          artifact.Hash(content),
		Size:            int64(len(content)),
	}
}

func TestBuildDocumentAttachesAndVerifiesEvidence(t *testing.T) {
	content := "GET /admin HTTP/1.1\r\nHost: app.example.test\r\n\r\n"
	refs := []*database.FindingEvidence{evidenceRef("e1", content)}
	doc := BuildDocument(BuildInput{
		Vulns:    []*database.Vulnerability{{ID: "v1", Title: "Exposed admin interface", Severity: "high", Status: "open"}},
		Evidence: map[string][]*database.FindingEvidence{"v1": refs},
	})
	if len(doc.Findings) != 1 || len(doc.Findings[0].Evidence) != 1 {
		t.Fatalf("document evidence = %+v", doc.Findings)
	}
	if !doc.Findings[0].Evidence[0].Verified {
		t.Fatal("intact evidence was not verified")
	}
	if doc.Findings[0].Evidence[0].Content != content {
		t.Fatal("evidence content was not carried into the document")
	}

	// A tampered capture must be flagged, never trusted.
	refs[0].Content = content + "tampered"
	tampered := BuildDocument(BuildInput{
		Vulns:    []*database.Vulnerability{{ID: "v1", Title: "Exposed admin interface", Severity: "high", Status: "open"}},
		Evidence: map[string][]*database.FindingEvidence{"v1": refs},
	})
	if tampered.Findings[0].Evidence[0].Verified {
		t.Fatal("tampered evidence was reported as verified")
	}
}

func TestMarkdownRendersVerifiableEvidence(t *testing.T) {
	content := "POST /login HTTP/1.1\r\n\r\nuser=admin' OR 1=1--"
	doc := BuildDocument(BuildInput{
		Vulns:    []*database.Vulnerability{{ID: "v1", Title: "/login SQLi", Severity: "critical", Status: "open"}},
		Evidence: map[string][]*database.FindingEvidence{"v1": {evidenceRef("e1", content)}},
	})
	md := RenderMarkdownDocument(doc)
	if !strings.Contains(md, "#### Verifiable Evidence") {
		t.Fatalf("markdown did not render the evidence section:\n%s", md)
	}
	if !strings.Contains(md, artifact.Hash(content)) {
		t.Fatal("markdown did not carry the content address")
	}
}

func TestRedactPoCWithholdsEvidenceBytes(t *testing.T) {
	content := "POST /login HTTP/1.1\r\n\r\nuser=admin' OR 1=1-- : a long enough PoC body"
	doc := BuildDocument(BuildInput{
		Vulns:     []*database.Vulnerability{{ID: "v1", Title: "/login SQLi", Severity: "critical", Status: "open", Evidence: content}},
		Evidence:  map[string][]*database.FindingEvidence{"v1": {evidenceRef("e1", content)}},
		RedactPoC: true,
	})
	ev := doc.Findings[0].Evidence[0]
	if !ev.Redacted {
		t.Fatal("evidence was not marked redacted")
	}
	if ev.Content == content {
		t.Fatal("redaction did not withhold the evidence bytes")
	}
	if ev.SHA256 != artifact.Hash(content) {
		t.Fatal("redaction must keep the content address so the artifact stays correlatable")
	}
}
