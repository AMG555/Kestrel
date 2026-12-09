package report

import (
	"strings"
	"testing"
	"time"

	"kestrel/internal/database"
)

func TestRenderMarkdownReport_TestObjectRegistry(t *testing.T) {
	opts := MarkdownReportOptions{
		Project: &database.Project{ID: "proj-1", Name: "Registry Test"},
		TestObjects: []*database.TestObject{
			{
				Kind:        "account",
				Identifier:  "pentest-runner@example.com",
				CleanupHint: "DELETE /api/users/runner",
				Status:      database.TestObjectStatusCleaned,
			},
			{
				Kind:       "network_listener",
				Identifier: "http_beacon://0.0.0.0:4444",
				Status:     database.TestObjectStatusActive,
			},
		},
	}
	out := RenderMarkdownReport(opts)

	if !strings.Contains(out, "## Test-Object Registry") {
		t.Fatalf("expected a test-object registry section, got:\n%s", out)
	}
	if !strings.Contains(out, "1 of 2 are not confirmed cleaned") {
		t.Fatalf("expected the left-behind warning, got:\n%s", out)
	}
	if !strings.Contains(out, "pentest-runner@example.com") || !strings.Contains(out, "http_beacon://0.0.0.0:4444") {
		t.Fatalf("expected both objects listed, got:\n%s", out)
	}
}

func TestRenderMarkdownReport_TestObjectAllCleaned(t *testing.T) {
	now := time.Now().UTC()
	opts := MarkdownReportOptions{
		Project: &database.Project{ID: "proj-1", Name: "Registry Test"},
		TestObjects: []*database.TestObject{
			{Kind: "file", Identifier: "s3://bucket/key", Status: database.TestObjectStatusCleaned, CleanedAt: &now},
		},
	}
	out := RenderMarkdownReport(opts)
	if !strings.Contains(out, "All tracked objects are confirmed cleaned") {
		t.Fatalf("expected the all-cleaned statement, got:\n%s", out)
	}
	if strings.Contains(out, "not confirmed cleaned") {
		t.Fatalf("should not warn when everything is cleaned, got:\n%s", out)
	}
}

func TestMdTableSafe(t *testing.T) {
	got := mdTableSafe("a|b\nc\r\nd")
	if strings.Contains(got, "|") && !strings.Contains(got, "\\|") {
		t.Fatalf("unescaped pipe in %q", got)
	}
	if strings.ContainsAny(got, "\n\r") {
		t.Fatalf("newlines not collapsed in %q", got)
	}
}
