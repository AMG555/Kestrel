package forge

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeCompleter struct {
	response string
	err      error
	lastSys  string
	lastUser string
}

func (f *fakeCompleter) Complete(_ context.Context, system, user string) (string, error) {
	f.lastSys = system
	f.lastUser = user
	return f.response, f.err
}

const validTemplateJSON = `{
  "id": "advisory-sql-injection",
  "name": "Advisory SQL Injection",
  "description": "Detect and prove SQL injection described by the advisory.",
  "match": {"types": ["sql", "cwe-89"], "title_contains": ["sql injection"]},
  "steps": [
    {"id": "target", "type": "target", "label": "Engagement target", "risk_score": 10},
    {"id": "detect", "type": "tool", "label": "Detect: parameterised-query probe", "risk_score": 20, "weight": 8},
    {"id": "finding", "type": "vulnerability", "label": "Suspected SQL injection", "risk_score": 80, "edge_type": "leads_to", "weight": 7},
    {"id": "verify", "type": "exploit", "label": "Verify: differential response proves injection", "verified": true, "risk_score": 70, "edge_type": "exploits", "weight": 9},
    {"id": "report", "type": "vulnerability", "label": "Confirmed SQL injection (reported)", "risk_score": 85, "edge_type": "enables", "weight": 6}
  ]
}`

func TestForgeValidatesGroundedDraft(t *testing.T) {
	fc := &fakeCompleter{response: "```json\n" + validTemplateJSON + "\n```"}
	adv := Advisory{ID: "CVE-2024-0001", Title: "SQL injection", Description: "A parameter is concatenated into a query."}

	d, err := Forge(context.Background(), fc, "test-model", adv)
	if err != nil {
		t.Fatalf("Forge: %v", err)
	}
	if !d.Valid() {
		t.Fatalf("expected a valid draft, issues: %v", d.Issues)
	}
	if d.Template.ID != "advisory-sql-injection" || len(d.Template.Steps) != 5 {
		t.Fatalf("unexpected template: %+v", d.Template)
	}
	if d.AdvisoryID != "CVE-2024-0001" || d.AdvisoryDigest != adv.Digest() {
		t.Fatalf("provenance missing: %+v", d)
	}
	if d.Model != "test-model" || d.Review.Reviewed {
		t.Fatalf("draft should be unreviewed and name its model: %+v", d)
	}
	// The prompt must carry the advisory text so the draft is grounded.
	if !strings.Contains(fc.lastUser, "A parameter is concatenated into a query.") {
		t.Fatalf("user prompt does not include the advisory description: %q", fc.lastUser)
	}
	if !strings.Contains(fc.lastSys, "verified") {
		t.Fatalf("system prompt does not state the schema: %q", fc.lastSys)
	}
}

func TestForgeKeepsInvalidDraftForReview(t *testing.T) {
	// No step carries verified:true.
	bad := `{"id":"no-verify","name":"No verify","match":{"types":["x"]},
		"steps":[{"id":"target","type":"target"},{"id":"a","type":"tool"},{"id":"b","type":"vulnerability"}]}`
	d, err := Forge(context.Background(), &fakeCompleter{response: bad}, "m", Advisory{Title: "t", Description: "d"})
	if err != nil {
		t.Fatalf("Forge should return an invalid draft, not an error: %v", err)
	}
	if d.Valid() {
		t.Fatal("draft with no verification checkpoint should be invalid")
	}
	if err := d.Approve("alice", time.Now()); err == nil {
		t.Fatal("an invalid draft must not be approvable")
	}
}

func TestForgeModelErrors(t *testing.T) {
	if _, err := Forge(context.Background(), nil, "m", Advisory{}); err == nil {
		t.Fatal("nil completer should error")
	}
	if _, err := Forge(context.Background(), &fakeCompleter{response: "not json at all"}, "m", Advisory{}); err == nil {
		t.Fatal("a response with no JSON object should error")
	}
}

func TestApproveAndPersist(t *testing.T) {
	fc := &fakeCompleter{response: validTemplateJSON}
	d, err := Forge(context.Background(), fc, "m", Advisory{ID: "CVE-1", Title: "t", Description: "d"})
	if err != nil {
		t.Fatalf("Forge: %v", err)
	}
	when := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	if err := d.Approve("alice", when); err != nil {
		t.Fatalf("Approve: %v", err)
	}
	if !d.Review.Reviewed || d.Review.ReviewedBy != "alice" || !d.Review.ReviewedAt.Equal(when) {
		t.Fatalf("review not recorded: %+v", d.Review)
	}

	path := filepath.Join(t.TempDir(), "draft.json")
	if err := SaveDraft(path, d); err != nil {
		t.Fatalf("SaveDraft: %v", err)
	}
	got, err := LoadDraft(path)
	if err != nil {
		t.Fatalf("LoadDraft: %v", err)
	}
	if !got.Review.Reviewed || got.Template.ID != d.Template.ID || got.AdvisoryDigest != d.AdvisoryDigest {
		t.Fatalf("round trip mismatch: %+v", got)
	}

	badPath := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(badPath, []byte(`{"version":99}`), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := LoadDraft(badPath); err == nil {
		t.Fatal("unsupported draft version should error")
	}
}

func TestParseAdvisoryCVE5(t *testing.T) {
	record := `{
	  "cveMetadata": {"cveId": "CVE-2024-1234", "state": "PUBLISHED"},
	  "containers": {"cna": {
	    "title": "Example component SQL injection",
	    "descriptions": [{"lang": "en", "value": "A crafted parameter reaches an unparameterised query."}],
	    "affected": [{"vendor": "Acme", "product": "Widget"}],
	    "problemTypes": [{"descriptions": [{"lang": "en", "type": "CWE", "description": "CWE-89"}]}],
	    "references": [{"url": "https://example.test/advisory/1"}],
	    "metrics": [{"cvssV3_1": {"baseSeverity": "HIGH"}}]
	  }}
	}`
	a, err := ParseAdvisory([]byte(record))
	if err != nil {
		t.Fatalf("ParseAdvisory: %v", err)
	}
	if a.ID != "CVE-2024-1234" || a.Severity != "high" {
		t.Fatalf("id/severity = %q/%q", a.ID, a.Severity)
	}
	if !strings.Contains(a.Description, "unparameterised query") {
		t.Fatalf("description = %q", a.Description)
	}
	if len(a.AffectedProducts) != 1 || a.AffectedProducts[0] != "Acme Widget" {
		t.Fatalf("affected = %v", a.AffectedProducts)
	}
	if len(a.CWEs) != 1 || a.CWEs[0] != "CWE-89" || len(a.References) != 1 {
		t.Fatalf("cwe/refs = %v / %v", a.CWEs, a.References)
	}
}

func TestParseAdvisoryFallbacks(t *testing.T) {
	simple, err := ParseAdvisory([]byte(`{"cve":"CVE-2020-9","title":"T","description":"D","severity":"critical"}`))
	if err != nil || simple.ID != "CVE-2020-9" || simple.Severity != "critical" {
		t.Fatalf("simple json: %+v err=%v", simple, err)
	}

	text, err := ParseAdvisory([]byte("# Advisory title\n\nBody line one.\nBody line two."))
	if err != nil {
		t.Fatalf("text: %v", err)
	}
	if text.Title != "Advisory title" || !strings.Contains(text.Description, "Body line two.") {
		t.Fatalf("text advisory = %+v", text)
	}

	if _, err := ParseAdvisory([]byte("   \n  ")); err == nil {
		t.Fatal("empty advisory should error")
	}
}
