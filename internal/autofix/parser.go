package autofix

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// HunkLine is one line inside a unified-diff hunk.
type HunkLine struct {
	Kind      byte // ' ', '-' or '+'
	Text      string
	NoNewline bool
}

// Hunk is one validated unified-diff hunk.
type Hunk struct {
	OldStart  int
	OldCount  int
	NewStart  int
	NewCount  int
	Section   string
	Lines     []HunkLine
	oldSeen   int
	newSeen   int
	LineCount int
	added     int
	removed   int
}

// FilePatch is one validated file section of a unified diff.
type FilePatch struct {
	Path         string
	Create       bool
	Hunks        []Hunk
	AddedLines   int
	RemovedLines int
}

var reHunkHeader = regexp.MustCompile(`^@@ -([0-9]+)(?:,([0-9]+))? \+([0-9]+)(?:,([0-9]+))? @@(?: (.*))?$`)

const noNewlineMarker = `\ No newline at end of file`

// ParsePatch parses and validates a unified diff against limits. It is purely
// syntactic: no file is read or written. Paths are confined to canonical
// relative slash paths; absolute paths, traversal, backslashes, drive letters,
// control characters and excluded credential/vendor paths are rejected. File
// deletion and binary/combined diffs are rejected; new-file creation is
// accepted only through /dev/null with an all-addition hunk.
func ParsePatch(diff string, limits Limits) ([]FilePatch, error) {
	limits, err := NormalizeLimits(limits)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(diff) == "" {
		return nil, fmt.Errorf("autofix: diff is empty")
	}
	if len(diff) > limits.MaxPatchBytes {
		return nil, fmt.Errorf("autofix: diff exceeds %d bytes", limits.MaxPatchBytes)
	}
	if strings.ContainsRune(diff, '\x00') {
		return nil, fmt.Errorf("autofix: diff must not contain NUL bytes")
	}
	lines := splitDiffLines(diff)
	if len(lines) == 0 {
		return nil, fmt.Errorf("autofix: diff is empty")
	}

	var patches []FilePatch
	seenPaths := make(map[string]bool)
	totalChanged := 0
	i := 0
	for i < len(lines) {
		line := lines[i]
		if isGitMetadataLine(line) {
			i++
			continue
		}
		if isRejectedGitMetadataLine(line) {
			return nil, fmt.Errorf("autofix: unsupported diff metadata: %s", truncateLine(line))
		}
		if !strings.HasPrefix(line, "--- ") {
			return nil, fmt.Errorf("autofix: expected file header '--- ' at diff line %d", i+1)
		}
		oldPath, oldNull, pErr := parseHeaderPath(strings.TrimPrefix(line, "--- "))
		if pErr != nil {
			return nil, fmt.Errorf("autofix: old path: %w", pErr)
		}
		i++
		if i >= len(lines) || !strings.HasPrefix(lines[i], "+++ ") {
			return nil, fmt.Errorf("autofix: expected '+++ ' header after '--- ' at diff line %d", i)
		}
		newPath, newNull, pErr := parseHeaderPath(strings.TrimPrefix(lines[i], "+++ "))
		if pErr != nil {
			return nil, fmt.Errorf("autofix: new path: %w", pErr)
		}
		i++
		if newNull {
			return nil, fmt.Errorf("autofix: deleting files is not supported")
		}
		fp := FilePatch{Create: oldNull}
		if oldNull {
			fp.Path = newPath
		} else {
			if oldPath != newPath {
				return nil, fmt.Errorf("autofix: old and new paths differ (%q vs %q); renames are not supported", oldPath, newPath)
			}
			fp.Path = oldPath
		}
		if seenPaths[fp.Path] {
			return nil, fmt.Errorf("autofix: duplicate file section for %q", fp.Path)
		}
		seenPaths[fp.Path] = true
		if len(patches)+1 > limits.MaxFiles {
			return nil, fmt.Errorf("autofix: diff changes more than %d files", limits.MaxFiles)
		}

		var prev *Hunk
		for i < len(lines) {
			line = lines[i]
			if strings.HasPrefix(line, "@@") {
				h, next, hErr := parseHunk(lines, i, limits, fp.Create)
				if hErr != nil {
					return nil, hErr
				}
				if prev != nil {
					prevStart := hunkStartIndex(prev.OldStart, prev.OldCount)
					curStart := hunkStartIndex(h.OldStart, h.OldCount)
					if curStart < prevStart+prev.OldCount || (prev.OldCount == 0 && curStart == prevStart) {
						return nil, fmt.Errorf("autofix: hunks for %q overlap or are out of order", fp.Path)
					}
				}
				if len(fp.Hunks)+1 > limits.MaxHunksPerFile {
					return nil, fmt.Errorf("autofix: %q has more than %d hunks", fp.Path, limits.MaxHunksPerFile)
				}
				prev = &h
				fp.Hunks = append(fp.Hunks, h)
				fp.AddedLines += h.added
				fp.RemovedLines += h.removed
				totalChanged += h.added + h.removed
				if totalChanged > limits.MaxChangedLines {
					return nil, fmt.Errorf("autofix: diff changes more than %d lines", limits.MaxChangedLines)
				}
				i = next
				continue
			}
			if isGitMetadataLine(line) || isRejectedGitMetadataLine(line) || strings.HasPrefix(line, "--- ") {
				break
			}
			return nil, fmt.Errorf("autofix: unexpected line inside %q section at diff line %d: %s", fp.Path, i+1, truncateLine(line))
		}
		if len(fp.Hunks) == 0 {
			return nil, fmt.Errorf("autofix: file section %q has no hunks", fp.Path)
		}
		if fp.Create {
			if len(fp.Hunks) != 1 {
				return nil, fmt.Errorf("autofix: new file %q must have exactly one hunk", fp.Path)
			}
			h := fp.Hunks[0]
			if h.OldStart != 0 || h.OldCount != 0 || h.NewStart != 1 || h.NewCount == 0 {
				return nil, fmt.Errorf("autofix: new file %q must use a -0,0 +1,N hunk", fp.Path)
			}
			for _, hl := range h.Lines {
				if hl.Kind != '+' {
					return nil, fmt.Errorf("autofix: new file %q hunk may contain only added lines", fp.Path)
				}
			}
		}
		patches = append(patches, fp)
	}
	if len(patches) == 0 {
		return nil, fmt.Errorf("autofix: diff contains no file patches")
	}
	return patches, nil
}

func hunkStartIndex(oldStart, oldCount int) int {
	if oldCount == 0 {
		return oldStart
	}
	return oldStart - 1
}

func splitDiffLines(diff string) []string {
	diff = strings.ReplaceAll(diff, "\r\n", "\n")
	lines := strings.Split(diff, "\n")
	if n := len(lines); n > 0 && lines[n-1] == "" {
		lines = lines[:n-1]
	}
	return lines
}

func isGitMetadataLine(line string) bool {
	for _, prefix := range []string{
		"diff --git ", "index ", "new file mode ",
	} {
		if strings.HasPrefix(line, prefix) {
			return true
		}
	}
	return false
}

func isRejectedGitMetadataLine(line string) bool {
	for _, prefix := range []string{
		"deleted file mode ", "rename from ", "rename to ", "copy from ", "copy to ",
		"similarity index ", "dissimilarity index ", "Binary files ", "GIT binary patch",
		"old mode ", "new mode ",
	} {
		if strings.HasPrefix(line, prefix) {
			return true
		}
	}
	return false
}

func parseHeaderPath(raw string) (path string, devNull bool, err error) {
	if idx := strings.IndexByte(raw, '\t'); idx >= 0 {
		// Standard unified diffs may append a timestamp after a tab.
		raw = raw[:idx]
	}
	if raw != strings.TrimSpace(raw) {
		return "", false, fmt.Errorf("path has leading or trailing whitespace")
	}
	if raw == "/dev/null" {
		return "", true, nil
	}
	if raw == "" {
		return "", false, fmt.Errorf("path is empty")
	}
	if strings.HasPrefix(raw, "a/") || strings.HasPrefix(raw, "b/") {
		raw = raw[2:]
	}
	p, err := parseRelativePath(raw)
	if err != nil {
		return "", false, err
	}
	return p, false, nil
}

func parseHunk(lines []string, start int, limits Limits, create bool) (Hunk, int, error) {
	m := reHunkHeader.FindStringSubmatch(lines[start])
	if m == nil {
		return Hunk{}, start, fmt.Errorf("autofix: malformed hunk header at diff line %d", start+1)
	}
	parseNum := func(s string, def int) (int, error) {
		if s == "" {
			return def, nil
		}
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 {
			return 0, fmt.Errorf("invalid number %q", s)
		}
		return n, nil
	}
	oldStart, err := parseNum(m[1], 0)
	if err != nil {
		return Hunk{}, start, fmt.Errorf("autofix: hunk header at diff line %d: %w", start+1, err)
	}
	oldCount, err := parseNum(m[2], 1)
	if err != nil {
		return Hunk{}, start, fmt.Errorf("autofix: hunk header at diff line %d: %w", start+1, err)
	}
	newStart, err := parseNum(m[3], 0)
	if err != nil {
		return Hunk{}, start, fmt.Errorf("autofix: hunk header at diff line %d: %w", start+1, err)
	}
	newCount, err := parseNum(m[4], 1)
	if err != nil {
		return Hunk{}, start, fmt.Errorf("autofix: hunk header at diff line %d: %w", start+1, err)
	}
	if strings.Contains(lines[start], "@@@") {
		return Hunk{}, start, fmt.Errorf("autofix: combined diffs are not supported")
	}
	if oldCount == 0 {
		if m[2] == "" { // omitted count defaults to 1, so count 0 must be explicit
			return Hunk{}, start, fmt.Errorf("autofix: invalid zero old count in hunk header")
		}
		if oldStart < 0 {
			return Hunk{}, start, fmt.Errorf("autofix: invalid old start in hunk header")
		}
	} else if oldStart < 1 {
		return Hunk{}, start, fmt.Errorf("autofix: hunk old start must be >= 1 when old lines are present")
	}
	if newCount == 0 {
		if m[4] == "" {
			return Hunk{}, start, fmt.Errorf("autofix: invalid zero new count in hunk header")
		}
		if newStart < 0 {
			return Hunk{}, start, fmt.Errorf("autofix: invalid new start in hunk header")
		}
	} else if newStart < 1 {
		return Hunk{}, start, fmt.Errorf("autofix: hunk new start must be >= 1 when new lines are present")
	}
	if oldCount == 0 && newCount == 0 {
		return Hunk{}, start, fmt.Errorf("autofix: hunk has no lines")
	}
	if oldCount > limits.MaxHunkLines || newCount > limits.MaxHunkLines {
		return Hunk{}, start, fmt.Errorf("autofix: hunk at diff line %d exceeds %d lines", start+1, limits.MaxHunkLines)
	}
	if create && (oldStart != 0 || oldCount != 0 || newStart != 1 || newCount == 0) {
		return Hunk{}, start, fmt.Errorf("autofix: new-file hunk must use -0,0 +1,N")
	}
	h := Hunk{
		OldStart: oldStart,
		OldCount: oldCount,
		NewStart: newStart,
		NewCount: newCount,
		Section:  m[5],
		Lines:    make([]HunkLine, 0, oldCount+newCount),
	}
	i := start + 1
	for h.oldSeen < oldCount || h.newSeen < newCount {
		if i >= len(lines) {
			return Hunk{}, start, fmt.Errorf("autofix: hunk at diff line %d ended early", start+1)
		}
		line := lines[i]
		i++
		if line == noNewlineMarker {
			if len(h.Lines) == 0 {
				return Hunk{}, start, fmt.Errorf("autofix: no-newline marker without a preceding hunk line at diff line %d", i)
			}
			if h.Lines[len(h.Lines)-1].NoNewline {
				return Hunk{}, start, fmt.Errorf("autofix: duplicate no-newline marker at diff line %d", i)
			}
			h.Lines[len(h.Lines)-1].NoNewline = true
			continue
		}
		if line == "" {
			return Hunk{}, start, fmt.Errorf("autofix: empty hunk line at diff line %d (context lines must start with a space)", i)
		}
		kind := line[0]
		text := line[1:]
		switch kind {
		case ' ':
			h.oldSeen++
			h.newSeen++
		case '-':
			h.oldSeen++
			h.removed++
		case '+':
			h.newSeen++
			h.added++
		default:
			return Hunk{}, start, fmt.Errorf("autofix: invalid hunk line prefix %q at diff line %d", kind, i)
		}
		if h.oldSeen > oldCount || h.newSeen > newCount {
			return Hunk{}, start, fmt.Errorf("autofix: hunk at diff line %d has more lines than its header declares", start+1)
		}
		h.Lines = append(h.Lines, HunkLine{Kind: kind, Text: text})
		h.LineCount++
		if h.LineCount > limits.MaxHunkLines {
			return Hunk{}, start, fmt.Errorf("autofix: hunk at diff line %d exceeds %d lines", start+1, limits.MaxHunkLines)
		}
	}
	if i < len(lines) && lines[i] == noNewlineMarker {
		if len(h.Lines) == 0 {
			return Hunk{}, start, fmt.Errorf("autofix: no-newline marker without a preceding hunk line at diff line %d", i+1)
		}
		h.Lines[len(h.Lines)-1].NoNewline = true
		i++
	}
	if h.oldSeen != oldCount || h.newSeen != newCount {
		return Hunk{}, start, fmt.Errorf("autofix: hunk at diff line %d line counts do not match header", start+1)
	}
	return h, i, nil
}

func truncateLine(line string) string {
	if len(line) > 120 {
		return line[:120] + "..."
	}
	return line
}
