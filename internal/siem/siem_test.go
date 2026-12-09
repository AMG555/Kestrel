package siem

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func sampleFindings() []Finding {
	return []Finding{
		{
			ID:          "f-1",
			Title:       "SQL injection | login",
			Description: "Union-based SQLi\non /login",
			Severity:    "high",
			CVSS:        8.1,
			CVE:         "cve-2024-0001",
			CWE:         "cwe-89",
			Target:      "https://acme.test/login",
			Confidence:  "confirmed",
			Discovered:  time.Unix(0, 0).UTC(),
		},
		{
			ID:       "f-2",
			Title:    "Missing header",
			Severity: "low",
			Target:   "https://acme.test/",
		},
	}
}

func TestWriteCEF_HeaderFieldsAndEscaping(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteCEF(&buf, sampleFindings()); err != nil {
		t.Fatalf("cef: %v", err)
	}
	lines := strings.Split(strings.TrimRight(buf.String(), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 lines, got %d: %q", len(lines), buf.String())
	}
	// High severity sorts first.
	if !strings.HasPrefix(lines[0], "CEF:0|Kestrel|Kestrel|1.0|CWE-89|") {
		t.Fatalf("unexpected first CEF header: %q", lines[0])
	}
	// Pipe in title must be escaped; newline flattened.
	if strings.Contains(lines[0], "SQL injection | login") {
		t.Fatalf("pipe in header not escaped: %q", lines[0])
	}
	if !strings.Contains(lines[0], `SQL injection \| login`) {
		t.Fatalf("expected escaped pipe, got %q", lines[0])
	}
	if strings.Contains(lines[0], "\n") || strings.Contains(lines[0], "\\n") {
		t.Fatalf("newline not flattened: %q", lines[0])
	}
	if !strings.Contains(lines[0], "|8|") {
		t.Fatalf("expected high severity score 8: %q", lines[0])
	}
}

func TestWriteCEF_Deterministic(t *testing.T) {
	var a, b bytes.Buffer
	if err := WriteCEF(&a, sampleFindings()); err != nil {
		t.Fatal(err)
	}
	if err := WriteCEF(&b, sampleFindings()); err != nil {
		t.Fatal(err)
	}
	if a.String() != b.String() {
		t.Fatalf("CEF output not deterministic")
	}
}

func TestSeverityScore(t *testing.T) {
	cases := map[string]int{
		"critical": 10, "HIGH": 8, "Medium": 5, "low": 3, "info": 1, "": 5,
	}
	for in, want := range cases {
		if got := severityScore(Finding{Severity: in}); got != want {
			t.Fatalf("severityScore(%q) = %d, want %d", in, got, want)
		}
	}
	if got := severityScore(Finding{CVSS: 9.2}); got != 9 {
		t.Fatalf("cvss fallback = %d, want 9", got)
	}
}

func TestWriteSTIX_ValidBundle(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteSTIX(&buf, sampleFindings(), time.Unix(0, 0).UTC()); err != nil {
		t.Fatalf("stix: %v", err)
	}
	var bundle struct {
		Type    string                   `json:"type"`
		ID      string                   `json:"id"`
		Objects []map[string]interface{} `json:"objects"`
	}
	if err := json.Unmarshal(buf.Bytes(), &bundle); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if bundle.Type != "bundle" || !strings.HasPrefix(bundle.ID, "bundle--") {
		t.Fatalf("bad bundle: %+v", bundle)
	}
	var vulns, inds int
	for _, o := range bundle.Objects {
		switch o["type"] {
		case "vulnerability":
			vulns++
			if o["spec_version"] != "2.1" {
				t.Fatalf("bad spec_version: %v", o["spec_version"])
			}
		case "indicator":
			inds++
		}
	}
	if vulns != len(sampleFindings()) {
		t.Fatalf("vulns = %d, want %d", vulns, len(sampleFindings()))
	}
	if inds == 0 {
		t.Fatalf("expected at least one indicator")
	}
}

func TestWriteSTIX_DeterministicIDs(t *testing.T) {
	now := time.Unix(0, 0).UTC()
	f := []Finding{{ID: "f-1", Title: "X", CVE: "CVE-2024-1"}}
	var a, b bytes.Buffer
	if err := WriteSTIX(&a, f, now); err != nil {
		t.Fatal(err)
	}
	if err := WriteSTIX(&b, f, now); err != nil {
		t.Fatal(err)
	}
	// The bundle id is random, but the object ids must be stable.
	if !strings.Contains(a.String(), stixID("vulnerability", "f-1/X")) {
		t.Fatalf("expected deterministic vulnerability id")
	}
	if stixID("vulnerability", "f-1/X") != stixID("vulnerability", "f-1/X") {
		t.Fatalf("stixID not stable")
	}
}
