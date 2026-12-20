package llmstxt

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExtractTitleSummary(t *testing.T) {
	cases := []struct {
		name        string
		content     string
		wantTitle   string
		wantSummary string
	}{
		{
			name:        "heading then prose",
			content:     "# Configuration Reference\n\nThe main configuration file is `config.yaml`.\n",
			wantTitle:   "Configuration Reference",
			wantSummary: "The main configuration file is config.yaml.",
		},
		{
			name:        "badge block skipped",
			content:     "# Kestrel\n\n[![Build](x)](y)\n\n![badge](z)\n\nKestrel is a scanner.\n",
			wantTitle:   "Kestrel",
			wantSummary: "Kestrel is a scanner.",
		},
		{
			name:        "fence skipped",
			content:     "# API\n\n```bash\necho hi\n```\n\nCall the API.\n",
			wantTitle:   "API",
			wantSummary: "Call the API.",
		},
		{
			name:        "no heading",
			content:     "Just prose.\n",
			wantTitle:   "",
			wantSummary: "",
		},
		{
			name:        "metadata and back link skipped",
			content:     "# Evaluation\n\nDate: 2026-12-17\nMode: read-only\n\n[Back to docs](README.md)\n\nThis paragraph spans\nseveral lines and\nends here.\n\nNext paragraph.\n",
			wantTitle:   "Evaluation",
			wantSummary: "This paragraph spans several lines and ends here.",
		},
		{
			name:        "blockquote and list skipped before prose",
			content:     "# Title\n\n- first item\n- second item\n\n> Quoted **tagline**.\n\nBody.\n",
			wantTitle:   "Title",
			wantSummary: "Quoted tagline.",
		},
		{
			name:        "table skipped",
			content:     "# Guide\n\n| A | B |\n|---|---|\n| 1 | 2 |\n\nReal summary.\n",
			wantTitle:   "Guide",
			wantSummary: "Real summary.",
		},
	}
	for _, tc := range cases {
		title, summary := extractTitleSummary(tc.content)
		if title != tc.wantTitle {
			t.Fatalf("%s: title = %q, want %q", tc.name, title, tc.wantTitle)
		}
		if summary != tc.wantSummary {
			t.Fatalf("%s: summary = %q, want %q", tc.name, summary, tc.wantSummary)
		}
	}
}

func TestGenerateIsDeterministicAndComplete(t *testing.T) {
	root := t.TempDir()
	write := func(rel, body string) {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("README.md", "# Kestrel\n\nAn agentic pentest platform.\n")
	write("INSTALL.md", "# Install Kestrel\n\nRun it from source or a container.\n")
	write("docs/b.md", "# Beta\n\nSecond page.\n")
	write("docs/a.md", "# Alpha\n\nFirst page.\n")

	short1, full1, err := Generate(root)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	short2, full2, err := Generate(root)
	if err != nil {
		t.Fatalf("Generate again: %v", err)
	}
	if string(short1) != string(short2) || string(full1) != string(full2) {
		t.Fatal("Generate is not deterministic")
	}

	s := string(short1)
	if !strings.Contains(s, "> An agentic pentest platform.") {
		t.Fatalf("short index missing README summary:\n%s", s)
	}
	// Sorted by path: a.md before b.md; INSTALL follows the README and precedes docs.
	if strings.Index(s, "INSTALL.md") < 0 {
		t.Fatalf("short index missing INSTALL.md:\n%s", s)
	}
	if strings.Index(s, "INSTALL.md") > strings.Index(s, "docs/a.md") {
		t.Fatalf("INSTALL.md should precede docs in index:\n%s", s)
	}
	if strings.Index(s, "docs/a.md") > strings.Index(s, "docs/b.md") {
		t.Fatalf("docs not sorted by path:\n%s", s)
	}
	if !strings.Contains(s, "llms-full.txt") {
		t.Fatalf("short index should point at the full file:\n%s", s)
	}
	f := string(full1)
	if !strings.Contains(f, "<!-- source: docs/a.md -->") || !strings.Contains(f, "First page.") {
		t.Fatalf("full text missing docs content:\n%s", f)
	}
}

// TestGeneratedFilesUpToDate enforces the CI sync: the committed llms.txt and
// llms-full.txt must match a fresh generation. Run `go generate ./internal/llmstxt`
// (or `go run ./cmd/llmsgen -root .`) after editing documentation.
func TestGeneratedFilesUpToDate(t *testing.T) {
	root := repoRoot(t)
	short, full, err := Generate(root)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	checkFile(t, root, ShortName, short)
	checkFile(t, root, FullName, full)
}

func checkFile(t *testing.T, root, name string, want []byte) {
	t.Helper()
	got, err := os.ReadFile(filepath.Join(root, name))
	if err != nil {
		t.Fatalf("%s missing: %v (run `go generate ./internal/llmstxt`)", name, err)
	}
	if string(got) != string(want) {
		t.Fatalf("%s is stale; run `go generate ./internal/llmstxt` to regenerate", name)
	}
}

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	for {
		if _, statErr := os.Stat(filepath.Join(dir, "go.mod")); statErr == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("could not locate go.mod above the test directory")
		}
		dir = parent
	}
}
