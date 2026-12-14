package database

import (
	"path/filepath"
	"strings"
	"testing"

	"kestrel/internal/artifact"

	"go.uber.org/zap"
)

func newEvidenceTestDB(t *testing.T) *DB {
	t.Helper()
	db, err := NewDB(filepath.Join(t.TempDir(), "evidence.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func TestAddFindingEvidenceStampsAddressAndNormalizes(t *testing.T) {
	db := newEvidenceTestDB(t)

	content := "POST /login HTTP/1.1\r\nHost: app.example.test\r\n\r\nuser=admin' OR 1=1--"
	saved, err := db.AddFindingEvidence(&FindingEvidence{
		VulnerabilityID: "vuln-1",
		ProjectID:       "proj-1",
		Kind:            "HTTP_REQUEST",
		Content:         content,
	})
	if err != nil {
		t.Fatalf("AddFindingEvidence: %v", err)
	}
	if saved.ID == "" {
		t.Fatal("evidence was saved without an id")
	}
	if saved.Kind != string(artifact.KindHTTPRequest) {
		t.Fatalf("kind = %q, want http_request", saved.Kind)
	}
	if saved.Role != string(artifact.RoleSupporting) {
		t.Fatalf("role = %q, want the supporting default", saved.Role)
	}
	if saved.Origin != string(artifact.OriginAgentReported) {
		t.Fatalf("origin = %q, want agent_reported by default", saved.Origin)
	}
	if saved.SHA256 != artifact.Hash(content) {
		t.Fatalf("sha256 = %q, want %q", saved.SHA256, artifact.Hash(content))
	}
	if saved.Size != int64(len(content)) {
		t.Fatalf("size = %d, want %d", saved.Size, len(content))
	}
	if !artifact.Verify(content, saved.SHA256) {
		t.Fatal("stored content does not verify against its own hash")
	}
}

func TestAddFindingEvidenceRejectsBadInput(t *testing.T) {
	db := newEvidenceTestDB(t)

	cases := map[string]*FindingEvidence{
		"no vulnerability": {Kind: "output", Content: "x"},
		"no content":       {VulnerabilityID: "v", Kind: "output"},
		"unknown kind":     {VulnerabilityID: "v", Kind: "screenshot", Content: "x"},
		"unknown role":     {VulnerabilityID: "v", Kind: "output", Role: "winner", Content: "x"},
		"unknown origin":   {VulnerabilityID: "v", Kind: "output", Origin: "guessed", Content: "x"},
		"over cap":         {VulnerabilityID: "v", Kind: "output", Content: strings.Repeat("a", artifact.MaxContentBytes+1)},
	}
	for name, in := range cases {
		if _, err := db.AddFindingEvidence(in); err == nil {
			t.Errorf("%s: expected an error, got none", name)
		}
	}
	if _, err := db.AddFindingEvidence(nil); err == nil {
		t.Error("nil evidence was accepted")
	}
}

func TestFindingEvidenceNoteIsBoundedToOneLine(t *testing.T) {
	db := newEvidenceTestDB(t)
	long := strings.Repeat("word ", artifact.MaxNoteRunes)
	saved, err := db.AddFindingEvidence(&FindingEvidence{
		VulnerabilityID: "v",
		Kind:            "output",
		Note:            "line one\nline two\t" + long,
		Content:         "capture",
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(saved.Note, "\n\r\t") {
		t.Fatalf("note was not flattened to one line: %q", saved.Note)
	}
	if len([]rune(saved.Note)) > artifact.MaxNoteRunes {
		t.Fatalf("note length = %d runes, over the %d cap", len([]rune(saved.Note)), artifact.MaxNoteRunes)
	}
}

func TestListAndGroupFindingEvidence(t *testing.T) {
	db := newEvidenceTestDB(t)

	for _, e := range []*FindingEvidence{
		{VulnerabilityID: "v1", ProjectID: "p1", Kind: "http_request", Role: "proof", Content: "request"},
		{VulnerabilityID: "v1", ProjectID: "p1", Kind: "http_response", Role: "proof", Content: "response"},
		{VulnerabilityID: "v2", ProjectID: "p1", Kind: "output", Role: "verification", Origin: "machine_observed", Content: "stdout"},
	} {
		if _, err := db.AddFindingEvidence(e); err != nil {
			t.Fatalf("add: %v", err)
		}
	}

	v1, err := db.ListFindingEvidence("v1")
	if err != nil {
		t.Fatal(err)
	}
	if len(v1) != 2 {
		t.Fatalf("v1 has %d artifacts, want 2", len(v1))
	}

	grouped, err := db.EvidenceByVulnerability("p1")
	if err != nil {
		t.Fatal(err)
	}
	if len(grouped["v1"]) != 2 || len(grouped["v2"]) != 1 {
		t.Fatalf("grouping wrong: v1=%d v2=%d", len(grouped["v1"]), len(grouped["v2"]))
	}
	if grouped["v2"][0].Origin != "machine_observed" {
		t.Fatalf("v2 origin = %q, want machine_observed", grouped["v2"][0].Origin)
	}

	// A project filter that matches nothing yields an empty map, not an error.
	other, err := db.EvidenceByVulnerability("nope")
	if err != nil {
		t.Fatal(err)
	}
	if len(other) != 0 {
		t.Fatalf("unexpected evidence for an unmatched project: %d", len(other))
	}

	if _, err := db.ListFindingEvidence(""); err == nil {
		t.Fatal("listing evidence without a finding id was accepted")
	}
}
