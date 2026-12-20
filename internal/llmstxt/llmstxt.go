// Package llmstxt generates the machine-readable documentation surface for
// coding agents: a concise llms.txt index (llmstxt.org shape) and an
// llms-full.txt that concatenates the long-form docs.
//
// Both files are committed at the repository root and kept in sync by a test
// that regenerates them and fails if the on-disk copies are stale. The output is
// deterministic — files are ordered by path — so the sync check is stable.
package llmstxt

//go:generate go run ../../cmd/llmsgen -root ../..

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode"
)

const (
	// ShortName is the concise index filename.
	ShortName = "llms.txt"
	// FullName is the full-documentation filename.
	FullName = "llms-full.txt"
	// ProjectName is the H1 used in the generated files.
	ProjectName = "Kestrel"
)

// Doc is one documentation source with its extracted title and summary.
type Doc struct {
	// Path is the repo-relative path using forward slashes.
	Path string
	// Title is the first-level heading, or the filename when there is none.
	Title string
	// Summary is the first prose paragraph after the heading.
	Summary string
	// Content is the raw markdown.
	Content string
}

// Generate builds both files from the docs rooted at root (the repo root).
// It returns the short index and the full concatenation, in that order.
func Generate(root string) (short []byte, full []byte, err error) {
	docs, err := collect(root)
	if err != nil {
		return nil, nil, err
	}
	if len(docs) == 0 {
		return nil, nil, fmt.Errorf("no documentation found under %s", root)
	}
	return renderShort(docs), renderFull(docs), nil
}

// collect returns README, then INSTALL (when present), then top-level docs,
// each group sorted by path.
func collect(root string) ([]Doc, error) {
	var out []Doc

	readme, err := readDoc(root, "README.md")
	if err == nil {
		out = append(out, readme)
	}
	install, err := readDoc(root, "INSTALL.md")
	if err == nil {
		out = append(out, install)
	}

	addGlob := func(pattern string) error {
		matches, err := filepath.Glob(filepath.Join(root, filepath.FromSlash(pattern)))
		if err != nil {
			return err
		}
		sort.Strings(matches)
		for _, m := range matches {
			rel, relErr := filepath.Rel(root, m)
			if relErr != nil {
				continue
			}
			rel = filepath.ToSlash(rel)
			if rel == "README.md" || rel == "INSTALL.md" {
				continue // already added as overview / install guide
			}
			doc, readErr := readDoc(root, rel)
			if readErr != nil {
				continue // skip unreadable entries
			}
			out = append(out, doc)
		}
		return nil
	}

	if err := addGlob("docs/*.md"); err != nil {
		return nil, err
	}
	return out, nil
}

func readDoc(root, rel string) (Doc, error) {
	raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
	if err != nil {
		return Doc{}, err
	}
	content := string(raw)
	doc := Doc{Path: rel, Content: content}
	doc.Title, doc.Summary = extractTitleSummary(content)
	if doc.Title == "" {
		doc.Title = strings.TrimSuffix(path.Base(rel), path.Ext(rel))
	}
	return doc, nil
}

var (
	// metadataLine matches evaluation/build front-matter lines such as
	// "Date: 2026-12-17" that often sit directly under a document heading.
	metadataLine = regexp.MustCompile(`(?i)^(?:date|status|build|mode|author|owner|version|last updated|last modified|license|scope):\s*`)
	// pureLinkLine matches a standalone navigation link like
	// "[Back to English documentation](README.md)".
	pureLinkLine = regexp.MustCompile(`^\[[^\]]+\]\([^)]+\)\s*$`)
	// listLine matches markdown bullet or numbered list items.
	listLine = regexp.MustCompile(`^(?:[-*+]\s|\d+\.\s)`)
)

// extractTitleSummary pulls the first markdown H1 and the first prose
// paragraph that follows it. Headings, blank lines, HTML comments, badges,
// tables, list items, metadata lines and code fences are skipped when looking
// for the summary, and multi-line paragraphs are joined so a wrapped sentence
// is not cut off at the first newline.
func extractTitleSummary(content string) (title, summary string) {
	lines := strings.Split(content, "\n")
	inFence := false
	inMetadata := false
	var para []string
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") {
			inFence = !inFence
			if len(para) > 0 {
				break
			}
			continue
		}
		if inFence {
			continue
		}
		if title == "" {
			if strings.HasPrefix(trimmed, "# ") {
				title = cleanInline(strings.TrimSpace(trimmed[2:]))
			}
			continue
		}
		if len(para) == 0 {
			if inMetadata {
				if trimmed == "" {
					inMetadata = false
				}
				continue
			}
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			if strings.HasPrefix(trimmed, "<!--") || strings.HasPrefix(trimmed, "<") ||
				strings.HasPrefix(trimmed, "!") || strings.HasPrefix(trimmed, "[![") {
				continue
			}
			if metadataLine.MatchString(trimmed) {
				inMetadata = true
				continue
			}
			if strings.HasPrefix(trimmed, "|") || isHorizontalRule(trimmed) ||
				pureLinkLine.MatchString(trimmed) || listLine.MatchString(trimmed) {
				continue
			}
			para = append(para, stripBlockquote(trimmed))
			continue
		}
		// A blank line or a new block ends the current paragraph.
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "```") ||
			strings.HasPrefix(trimmed, "<") || strings.HasPrefix(trimmed, "|") ||
			isHorizontalRule(trimmed) || metadataLine.MatchString(trimmed) ||
			pureLinkLine.MatchString(trimmed) || listLine.MatchString(trimmed) {
			break
		}
		para = append(para, stripBlockquote(trimmed))
	}
	if len(para) > 0 {
		summary = truncate(cleanInline(strings.Join(para, " ")), 240)
	}
	return title, summary
}

func stripBlockquote(line string) string {
	return strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(line), ">"))
}

func isHorizontalRule(line string) bool {
	s := strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(line, "-", ""), "*", ""), "_", "")
	return strings.TrimSpace(s) == "" && len(strings.TrimSpace(line)) >= 3
}

// cleanInline strips the most common inline markdown so summaries read cleanly
// in a plain-text index.
func cleanInline(s string) string {
	// A blockquote marker is a common summary style (e.g. README taglines).
	s = strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(s), ">"))
	// Drop markdown link targets: `[label](url)` -> `label`.
	for {
		open := strings.Index(s, "](")
		if open < 0 {
			break
		}
		close := strings.Index(s[open+2:], ")")
		if close < 0 {
			break
		}
		s = s[:open] + s[open+2+close+1:]
	}
	replacer := strings.NewReplacer(
		"**", "",
		"`", "",
		"*", "",
		"[", "",
		"]", "",
	)
	s = replacer.Replace(s)
	return strings.Join(strings.Fields(s), " ")
}

func truncate(s string, limit int) string {
	r := []rune(s)
	if len(r) <= limit {
		return s
	}
	cut := r[:limit-1]
	for i := len(cut) - 1; i > limit/2; i-- {
		if unicode.IsSpace(cut[i]) {
			return strings.TrimSpace(string(cut[:i])) + "…"
		}
	}
	return strings.TrimSpace(string(cut)) + "…"
}

func renderShort(docs []Doc) []byte {
	var b strings.Builder
	b.WriteString("# " + ProjectName + "\n\n")

	overview := docs[0]
	if overview.Path == "README.md" {
		b.WriteString("> " + firstSentence(overview) + "\n\n")
		docs = docs[1:]
	} else {
		b.WriteString("> " + ProjectName + " documentation\n\n")
	}

	b.WriteString("Machine-readable index of the Kestrel docs. The full text of every\n")
	b.WriteString("page below is concatenated in `llms-full.txt`.\n\n")

	b.WriteString("## Documentation\n\n")
	for _, d := range docs {
		line := "- [" + escaped(d.Title) + "](" + d.Path + ")"
		if d.Summary != "" {
			line += ": " + escaped(d.Summary)
		}
		b.WriteString(line + "\n")
	}
	b.WriteString("\n## Full text\n\n")
	b.WriteString("- [llms-full.txt](llms-full.txt): every documentation page concatenated for bulk ingestion\n")
	return []byte(b.String())
}

func renderFull(docs []Doc) []byte {
	var b strings.Builder
	b.WriteString("# " + ProjectName + " — Full Documentation\n\n")
	b.WriteString("This file concatenates every documentation page for bulk ingestion.\n")
	b.WriteString("Per-page index: see `llms.txt`.\n\n")
	for _, d := range docs {
		if d.Path == "README.md" {
			// The README is summarized in llms.txt; keep it out of the bulk file
			// so a badge/demo block does not leak raw URLs into the corpus.
			continue
		}
		b.WriteString("---\n\n")
		b.WriteString("<!-- source: " + d.Path + " -->\n\n")
		b.WriteString(strings.TrimRight(d.Content, "\n"))
		b.WriteString("\n\n")
	}
	return []byte(b.String())
}

func firstSentence(d Doc) string {
	if d.Summary != "" {
		return d.Summary
	}
	return ProjectName + " documentation"
}

func escaped(s string) string {
	return strings.ReplaceAll(strings.TrimSpace(s), "\n", " ")
}
