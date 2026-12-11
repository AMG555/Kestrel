package pdfreport

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"time"
)

// validatePDF checks the structural invariants every renderer output must hold:
// the header/EOF, and an xref whose every object offset points at the matching
// "N 0 obj" header. It returns the parsed object offsets.
func validatePDF(t *testing.T, b []byte) map[int]int {
	t.Helper()
	if !bytes.HasPrefix(b, []byte("%PDF-1.4\n")) {
		t.Fatalf("missing PDF header, got %q", firstBytes(b, 12))
	}
	if !bytes.HasSuffix(b, []byte("%%EOF\n")) {
		t.Fatalf("missing %%EOF, got %q", lastBytes(b, 12))
	}
	s := string(b)
	xi := strings.LastIndex(s, "startxref")
	if xi < 0 {
		t.Fatal("no startxref")
	}
	var off int
	if _, err := fmt.Sscanf(s[xi:], "startxref\n%d", &off); err != nil {
		t.Fatalf("parse startxref: %v", err)
	}
	if off <= 0 || off >= len(b) || !strings.HasPrefix(s[off:], "xref\n") {
		t.Fatalf("startxref %d does not point at an xref table", off)
	}
	rest := s[off+len("xref\n"):]
	var first, count int
	if _, err := fmt.Sscanf(rest, "%d %d", &first, &count); err != nil {
		t.Fatalf("parse xref header: %v", err)
	}
	if first != 0 {
		t.Fatalf("xref must start at object 0, got %d", first)
	}
	nl := strings.Index(rest, "\n")
	if nl < 0 {
		t.Fatal("malformed xref header")
	}
	entries := rest[nl+1:]
	offsets := make(map[int]int, count)
	for i := 0; i < count; i++ {
		if (i+1)*20 > len(entries) {
			t.Fatalf("xref entry %d truncated", i)
		}
		e := entries[i*20 : i*20+20]
		var o int
		if _, err := fmt.Sscanf(e, "%d", &o); err != nil {
			t.Fatalf("parse xref entry %d (%q): %v", i, e, err)
		}
		if i == 0 {
			continue
		}
		if o <= 0 || o >= len(b) {
			t.Fatalf("object %d offset %d out of range", i, o)
		}
		want := fmt.Sprintf("%d 0 obj", i)
		if !bytes.HasPrefix(b[o:], []byte(want)) {
			t.Fatalf("object %d offset %d points at %q, want %q", i, o, firstBytes(b[o:], 16), want)
		}
		offsets[i] = o
	}
	return offsets
}

func firstBytes(b []byte, n int) []byte {
	if len(b) < n {
		return b
	}
	return b[:n]
}

func lastBytes(b []byte, n int) []byte {
	if len(b) < n {
		return b
	}
	return b[len(b)-n:]
}

func sampleOptions() Options {
	return Options{
		Title:       "Security Assessment Report",
		Project:     "Acme",
		GeneratedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		Summary:     []string{"Total: 2", "Critical: 1"},
		Findings: []Finding{
			{
				Title: "Reflected XSS", Severity: "high", Status: "confirmed",
				Target: "https://example.test/search?q=",
				Lines:  []string{"A reflected cross-site scripting issue in the search parameter.", "Remediation: encode the parameter."},
			},
			{
				Title: "Weak TLS", Severity: "medium", Status: "suspected",
				Target: "https://example.test/",
				Lines:  []string{"The endpoint negotiates TLS 1.0."},
			},
		},
	}
}

func TestRenderProducesValidPDF(t *testing.T) {
	t.Parallel()
	out := Render(sampleOptions())
	validatePDF(t, out)
	for _, want := range []string{"Security Assessment Report", "Reflected XSS", "HIGH - Reflected XSS", "Weak TLS", "Summary", "Findings"} {
		if !bytes.Contains(out, []byte(want)) {
			t.Fatalf("rendered PDF is missing %q", want)
		}
	}
	if !bytes.Contains(out, []byte("/Font << /F1 3 0 R /F2 4 0 R >>")) {
		t.Fatal("page is missing font resources")
	}
}

func TestRenderIsDeterministic(t *testing.T) {
	t.Parallel()
	a := Render(sampleOptions())
	b := Render(sampleOptions())
	if !bytes.Equal(a, b) {
		t.Fatal("two renders of the same options differ")
	}
	// A clock-free render must not bake in a creation date.
	opts := sampleOptions()
	opts.GeneratedAt = time.Time{}
	out := Render(opts)
	if bytes.Contains(out, []byte("/CreationDate")) {
		t.Fatal("a zero GeneratedAt must not emit a creation date")
	}
	if !bytes.Equal(out, Render(opts)) {
		t.Fatal("a clock-free render is not stable")
	}
}

func TestRenderEmptyFindings(t *testing.T) {
	t.Parallel()
	out := Render(Options{Title: "Empty"})
	validatePDF(t, out)
	if !bytes.Contains(out, []byte("No findings recorded.")) {
		t.Fatal("an empty report should say so")
	}
}

func TestRenderEscapesAndEncodes(t *testing.T) {
	t.Parallel()
	opts := Options{
		Title: `Report (final) \ draft`,
		Findings: []Finding{{
			Title:    `Paren ) and backslash \ and unicode é and emoji 🚀`,
			Severity: "low",
			Lines:    []string{"line one\nline two"},
		}},
	}
	out := Render(opts)
	validatePDF(t, out)
	if !bytes.Contains(out, []byte(`Report \(final\) \\ draft`)) {
		t.Fatal("parentheses/backslash in the title were not escaped")
	}
	// The accented rune must be a single WinAnsi byte, never raw UTF-8.
	if !bytes.Contains(out, []byte{0xE9}) {
		t.Fatal("é was not encoded to the WinAnsi byte 0xE9")
	}
	if bytes.Contains(out, []byte("é")) {
		t.Fatal("raw UTF-8 leaked into the content stream")
	}
	// The unmappable emoji degrades to a question mark rather than corrupting the
	// stream.
	if !bytes.Contains(out, []byte("emoji ?")) {
		t.Fatal("an unmappable rune should degrade to '?'")
	}
}

func TestRenderPaginates(t *testing.T) {
	t.Parallel()
	findings := make([]Finding, 0, 120)
	for i := 0; i < 120; i++ {
		findings = append(findings, Finding{
			Title:    fmt.Sprintf("Finding %d", i),
			Severity: "low",
			Lines:    []string{strings.Repeat("lorem ipsum dolor sit amet ", 6)},
		})
	}
	out := Render(Options{Title: "Many", Findings: findings})
	validatePDF(t, out)
	pages := bytes.Count(out, []byte("/Type /Page "))
	if pages < 2 {
		t.Fatalf("expected multiple pages, got %d", pages)
	}
	if !bytes.Contains(out, []byte(fmt.Sprintf("/Count %d ", pages))) {
		t.Fatalf("page tree count does not match the %d page objects", pages)
	}
}

func TestRenderWrapsLongWords(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("A", 400)
	out := Render(Options{Findings: []Finding{{Title: long, Severity: "low"}}})
	validatePDF(t, out)
	// A 400-char token at 12pt cannot fit one line, so it must be split across
	// several Tj operators.
	if got := bytes.Count(out, []byte("Tj")); got < 3 {
		t.Fatalf("a long line did not wrap (only %d text runs)", got)
	}
}

func TestWrapText(t *testing.T) {
	t.Parallel()
	got := wrapText("the quick brown fox", 9)
	want := []string{"the quick", "brown fox"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("wrapText = %q, want %q", got, want)
	}
	// A hard split of an over-long token.
	got = wrapText(strings.Repeat("x", 7), 3)
	if strings.Join(got, "|") != "xxx|xxx|x" {
		t.Fatalf("hard split = %q", got)
	}
	// An explicit newline is preserved as an empty line between paragraphs.
	got = wrapText("a\n\nb", 10)
	if strings.Join(got, "|") != "a||b" {
		t.Fatalf("newline handling = %q", got)
	}
}

func TestMaxCharsPositive(t *testing.T) {
	t.Parallel()
	if maxChars(10, false) <= 0 || maxChars(20, true) <= 0 {
		t.Fatal("maxChars must always be positive")
	}
}
