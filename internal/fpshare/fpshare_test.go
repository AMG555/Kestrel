package fpshare

import (
	"encoding/json"
	"strings"
	"testing"

	"kestrel/internal/database"
	"kestrel/internal/report"
)

var testKey = []byte("0123456789abcdef")

func suppressedMap(vulns ...*database.Vulnerability) map[string]string {
	out := make(map[string]string, len(vulns))
	for _, v := range vulns {
		out[report.FindingFingerprint(v)] = "acknowledged false positive"
	}
	return out
}

func TestBuildRequiresAKey(t *testing.T) {
	v := &database.Vulnerability{ID: "1", Title: "XSS", Type: "CWE-79", Severity: "high"}
	for _, key := range [][]byte{nil, {}, []byte("short")} {
		if _, err := Build([]*database.Vulnerability{v}, suppressedMap(v), key); err == nil {
			t.Fatalf("Build accepted a key of length %d; an unkeyed hash is not anonymization", len(key))
		}
	}
}

func TestBuildOnlyIncludesSuppressedFindings(t *testing.T) {
	suppressed := &database.Vulnerability{ID: "1", Title: "Reflected XSS", Type: "CWE-79", Severity: "high"}
	kept := &database.Vulnerability{ID: "2", Title: "Open redirect", Type: "CWE-601", Severity: "medium"}

	corpus, err := Build([]*database.Vulnerability{suppressed, kept}, suppressedMap(suppressed), testKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(corpus.Records) != 1 {
		t.Fatalf("got %d records, want only the suppressed one", len(corpus.Records))
	}
	if corpus.Records[0].RuleID != "CWE-79" {
		t.Fatalf("kept the wrong finding: %+v", corpus.Records[0])
	}
}

// TestBuildWithholdsIdentifiers is the core anonymity invariant: none of the
// operator's hostnames, titles, reasons, actors or evidence may survive into
// the corpus, in any encoded form we can check for.
func TestBuildWithholdsIdentifiers(t *testing.T) {
	secretTitle := "SQL injection on the admin console at admin.example.com"
	v := &database.Vulnerability{
		ID:       "1",
		Title:    secretTitle,
		Type:     "CWE-89",
		Severity: "critical",
		Target:   "https://admin.example.com/login?next=1",
		Evidence: "POST /login with payload ' OR 1=1 -- returned 200",
	}
	suppressed := map[string]string{report.FindingFingerprint(v): "known FP for admin.example.com, acknowledged by alice@example.com"}

	corpus, err := Build([]*database.Vulnerability{v}, suppressed, testKey)
	if err != nil {
		t.Fatal(err)
	}
	out, err := Marshal(corpus, true)
	if err != nil {
		t.Fatal(err)
	}
	text := string(out)
	for _, forbidden := range []string{
		"admin.example.com", "example.com", "https://", "/login",
		"payload", "1=1", "alice@example.com", "acknowledged",
		"SQL injection on the admin console",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("corpus leaked %q:\n%s", forbidden, text)
		}
	}
	// The non-identifying rule token is expected to survive.
	if !strings.Contains(text, `"rule_id": "CWE-89"`) {
		t.Fatalf("corpus dropped the non-identifying rule token:\n%s", text)
	}
}

func TestBuildHashesAreHostIndependentAndDeduplicated(t *testing.T) {
	a := &database.Vulnerability{ID: "a", Title: "Reflected XSS", Type: "CWE-79", Severity: "high", Target: "https://one.example.net/x"}
	b := &database.Vulnerability{ID: "b", Title: "reflected  xss ", Type: "CWE-79", Severity: "HIGH", Target: "https://two.example.org/y"}
	suppressed := map[string]string{report.FindingFingerprint(a): "fp", report.FindingFingerprint(b): "fp"}

	corpus, err := Build([]*database.Vulnerability{a, b}, suppressed, testKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(corpus.Records) != 1 {
		t.Fatalf("the same pattern on two hosts produced %d records, want 1: %+v", len(corpus.Records), corpus.Records)
	}
	if corpus.Records[0].Severity != "high" {
		t.Fatalf("severity = %q, want normalized high", corpus.Records[0].Severity)
	}
}

func TestBuildNamesUnratedSeverity(t *testing.T) {
	v := &database.Vulnerability{ID: "1", Title: "Mystery", Type: "CWE-200", Severity: "sev:critical"}
	corpus, err := Build([]*database.Vulnerability{v}, suppressedMap(v), testKey)
	if err != nil {
		t.Fatal(err)
	}
	if got := corpus.Records[0].Severity; got != "unrated" {
		t.Fatalf("severity = %q, want unrated", got)
	}
}

func TestBuildDropsFreeTextRuleToken(t *testing.T) {
	for _, typ := range []string{"", "SQL Injection", "admin.example.com", "org.example.com/x", "CWE-79 / XSS"} {
		v := &database.Vulnerability{ID: "1", Title: "A title", Type: typ, Severity: "low"}
		corpus, err := Build([]*database.Vulnerability{v}, suppressedMap(v), testKey)
		if err != nil {
			t.Fatal(err)
		}
		if corpus.Records[0].RuleID != "" {
			t.Fatalf("type %q survived as rule_id %q", typ, corpus.Records[0].RuleID)
		}
	}
}

func TestBuildIsDeterministic(t *testing.T) {
	vulns := []*database.Vulnerability{
		{ID: "1", Title: "Bravo", Type: "CWE-1", Severity: "low"},
		{ID: "2", Title: "Alpha", Type: "CWE-2", Severity: "high"},
		{ID: "3", Title: "Charlie", Type: "CWE-3", Severity: "medium"},
	}
	suppressed := suppressedMap(vulns...)
	first, err := Build(vulns, suppressed, testKey)
	if err != nil {
		t.Fatal(err)
	}
	reversed, err := Build([]*database.Vulnerability{vulns[2], vulns[1], vulns[0]}, suppressed, testKey)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := json.Marshal(first)
	b, _ := json.Marshal(reversed)
	if string(a) != string(b) {
		t.Fatalf("corpus is not order-stable:\n%s\n%s", a, b)
	}
}
