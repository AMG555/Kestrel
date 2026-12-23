package project

import (
	"strings"
	"testing"

	"kestrel/internal/database"
)

func TestBuildScopeBlock_targetsExcludeNotes(t *testing.T) {
	proj := &database.Project{
		ID:        "p1",
		Name:      "Acme",
		ScopeJSON: `{"targets":["https://app.example.com"],"exclude":["*.cdn.example.com"],"notes":"Web layer only"}`,
	}
	block := BuildScopeBlock(proj)
	if !strings.Contains(block, "https://app.example.com") {
		t.Fatalf("missing target: %s", block)
	}
	if !strings.Contains(block, "cdn.example.com") {
		t.Fatalf("missing exclude: %s", block)
	}
	if !strings.Contains(block, "Web layer only") {
		t.Fatalf("missing notes: %s", block)
	}
}

func TestBuildScopeBlock_scopeFileAliases(t *testing.T) {
	proj := &database.Project{
		ID:        "p2",
		Name:      "Alias",
		ScopeJSON: `{"in_scope":["https://app.example.com"],"out_of_scope":["*.gov"],"notes":"bounded"}`,
	}
	block := BuildScopeBlock(proj)
	if !strings.Contains(block, "https://app.example.com") || !strings.Contains(block, "*.gov") {
		t.Fatalf("alias scope not rendered: %s", block)
	}
	if strings.Contains(block, "no targets/exclude/notes fields were recognised") {
		t.Fatalf("alias scope still reported as unrecognised: %s", block)
	}
	if !strings.Contains(block, "**Allowed targets**") || !strings.Contains(block, "**Explicitly excluded**") {
		t.Fatalf("alias scope block missing headings: %s", block)
	}
}

func TestBuildScopeBlock_empty(t *testing.T) {
	if BuildScopeBlock(&database.Project{Name: "X"}) != "" {
		t.Fatal("expected empty")
	}
}

func TestBuildScopeBlock_invalidJSON(t *testing.T) {
	proj := &database.Project{Name: "X", ScopeJSON: `{not json`}
	block := BuildScopeBlock(proj)
	if !strings.Contains(block, "not valid JSON") {
		t.Fatalf("unexpected: %s", block)
	}
}
