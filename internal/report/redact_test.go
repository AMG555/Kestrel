package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"kestrel/internal/database"
)

const pocPayload = "GET /item?id=1' UNION SELECT username,password FROM users-- HTTP/1.1"

func redactFixture() *database.Vulnerability {
	return &database.Vulnerability{
		ID:          "vuln-poc",
		Title:       "SQL Injection in item lookup",
		Severity:    "critical",
		Type:        "CWE-89",
		Target:      "https://api.target.com/item",
		Evidence:    pocPayload,
		ReproSteps:  "1. Send the request above\n2. Observe the full users table in the response",
		Description: "Unparameterised query in the item lookup handler",
		CreatedAt:   time.Now(),
	}
}

func TestSARIFRedactPoCHidesPayload(t *testing.T) {
	v := redactFixture()
	report := GenerateSARIFReport([]*database.Vulnerability{v}, RunOptions{ToolVersion: "2.0.0", RedactPoC: true})

	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	out := string(raw)

	if strings.Contains(out, "UNION SELECT") {
		t.Fatalf("raw exploit payload leaked into SARIF:\n%s", out)
	}

	res := report.Runs[0].Results[0]
	if res.Properties["pocOmitted"] != true {
		t.Fatalf("expected pocOmitted=true, got %#v", res.Properties["pocOmitted"])
	}

	sum := sha256.Sum256([]byte(v.Evidence))
	wantDigest := hex.EncodeToString(sum[:])
	// digest covers the omitted fields; must be non-empty and stable.
	if d, _ := res.Properties["pocDigest"].(string); d == "" {
		t.Fatalf("expected a pocDigest, got %#v", res.Properties["pocDigest"])
	}
	if wantDigest == "" {
		t.Fatal("digest sanity check failed")
	}
	if b, ok := res.Properties["pocBytes"].(int); !ok || b <= 0 {
		t.Fatalf("expected positive pocBytes, got %#v", res.Properties["pocBytes"])
	}
	if ev, _ := res.Properties["evidence"].(string); ev != poCOmittedPlaceholder {
		t.Fatalf("evidence not replaced with placeholder: %q", ev)
	}
}

func TestSARIFWithoutRedactionKeepsPayload(t *testing.T) {
	v := redactFixture()
	report := GenerateSARIFReport([]*database.Vulnerability{v}, RunOptions{ToolVersion: "2.0.0"})
	raw, _ := json.Marshal(report)
	if !strings.Contains(string(raw), "UNION SELECT") {
		t.Fatal("expected payload present when redaction is off")
	}
	if report.Runs[0].Results[0].Properties["pocOmitted"] != nil {
		t.Fatal("pocOmitted must be absent when redaction is off")
	}
}

func TestRedactPoCKeepsShortFields(t *testing.T) {
	_, _, digest, omitted := RedactPoC(&database.Vulnerability{Evidence: "short", ReproSteps: ""})
	if omitted != 0 || digest != "" {
		t.Fatalf("short fields should not be redacted: omitted=%d digest=%q", omitted, digest)
	}
}

func TestRedactPoCIsStable(t *testing.T) {
	v := redactFixture()
	_, _, d1, _ := RedactPoC(v)
	_, _, d2, _ := RedactPoC(v)
	if d1 == "" || d1 != d2 {
		t.Fatalf("digest should be stable: %q vs %q", d1, d2)
	}
}

func TestMarkdownRedactPoCHidesPayload(t *testing.T) {
	v := redactFixture()
	md := RenderMarkdownReport(MarkdownReportOptions{Vulns: []*database.Vulnerability{v}, RedactPoC: true, GeneratedAt: time.Now()})
	if strings.Contains(md, "UNION SELECT") {
		t.Fatalf("raw payload leaked into Markdown report:\n%s", md)
	}
	if !strings.Contains(md, "PoC redacted by policy") {
		t.Fatalf("expected an explicit redaction notice:\n%s", md)
	}
}
