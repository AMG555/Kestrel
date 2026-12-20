package autofix

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path"
	"strings"
)

// applyFilePatch applies one parsed file patch inside dst, the disposable copy
// root. It reads the current copy of the file, validates every hunk line
// against it, and writes the patched bytes back to the copy only. The
// configured source root is never touched.
func applyFilePatch(dst *os.Root, fp FilePatch, limits Limits) (FileChange, error) {
	if dst == nil {
		return FileChange{}, fmt.Errorf("autofix: disposable root is nil")
	}
	if _, err := parseRelativePath(fp.Path); err != nil {
		return FileChange{}, fmt.Errorf("autofix: refusing unsafe path %q: %w", fp.Path, err)
	}
	if err := ensureNoSymlinkPath(dst, fp.Path); err != nil {
		return FileChange{}, fmt.Errorf("autofix: %q: %w", fp.Path, err)
	}

	var (
		original []byte
		oldSHA   string
		mode     os.FileMode = 0o644
	)
	if fp.Create {
		_, statErr := dst.Lstat(fp.Path)
		switch {
		case statErr == nil:
			return FileChange{}, fmt.Errorf("autofix: cannot create %q because it already exists", fp.Path)
		case !errors.Is(statErr, os.ErrNotExist):
			return FileChange{}, fmt.Errorf("autofix: inspect %q: %w", fp.Path, statErr)
		}
	} else {
		info, statErr := dst.Lstat(fp.Path)
		if statErr != nil {
			if errors.Is(statErr, os.ErrNotExist) {
				return FileChange{}, fmt.Errorf("autofix: target file %q does not exist in the source tree", fp.Path)
			}
			return FileChange{}, fmt.Errorf("autofix: inspect %q: %w", fp.Path, statErr)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return FileChange{}, fmt.Errorf("autofix: target file %q is a symlink", fp.Path)
		}
		if !info.Mode().IsRegular() {
			return FileChange{}, fmt.Errorf("autofix: target %q is not a regular file", fp.Path)
		}
		if info.Size() > int64(limits.MaxFileBytes) {
			return FileChange{}, fmt.Errorf("autofix: target file %q exceeds %d bytes", fp.Path, limits.MaxFileBytes)
		}
		data, readErr := dst.ReadFile(fp.Path)
		if readErr != nil {
			return FileChange{}, fmt.Errorf("autofix: read %q: %w", fp.Path, readErr)
		}
		if len(data) > limits.MaxFileBytes {
			return FileChange{}, fmt.Errorf("autofix: target file %q exceeds %d bytes", fp.Path, limits.MaxFileBytes)
		}
		if bytes.IndexByte(data, 0) >= 0 {
			return FileChange{}, fmt.Errorf("autofix: binary file %q is not supported", fp.Path)
		}
		original = data
		oldSHA = sha256Hex(data)
		if perm := info.Mode().Perm(); perm != 0 {
			mode = perm
		}
	}

	patched, err := applyHunks(original, fp)
	if err != nil {
		return FileChange{}, fmt.Errorf("autofix: %q: %w", fp.Path, err)
	}
	if len(patched) > limits.MaxFileBytes {
		return FileChange{}, fmt.Errorf("autofix: patched file %q exceeds %d bytes", fp.Path, limits.MaxFileBytes)
	}
	if bytes.IndexByte(patched, 0) >= 0 {
		return FileChange{}, fmt.Errorf("autofix: patched content for %q contains NUL bytes", fp.Path)
	}

	if dir := path.Dir(fp.Path); dir != "." && dir != "" {
		if err := dst.MkdirAll(dir, 0o755); err != nil {
			return FileChange{}, fmt.Errorf("autofix: create directory for %q: %w", fp.Path, err)
		}
	}
	if err := dst.WriteFile(fp.Path, patched, mode); err != nil {
		return FileChange{}, fmt.Errorf("autofix: write patched file %q: %w", fp.Path, err)
	}

	action := "modify"
	if fp.Create {
		action = "create"
	}
	return FileChange{
		Path:         fp.Path,
		Action:       action,
		OldSHA256:    oldSHA,
		NewSHA256:    sha256Hex(patched),
		AddedLines:   fp.AddedLines,
		RemovedLines: fp.RemovedLines,
	}, nil
}

func applyHunks(original []byte, fp FilePatch) ([]byte, error) {
	if bytes.IndexByte(original, 0) >= 0 {
		return nil, fmt.Errorf("binary files are not supported")
	}
	origLines, origHasNewline := splitFileLines(string(original))
	if fp.Create && len(origLines) != 0 {
		return nil, fmt.Errorf("new-file patch targets existing content")
	}
	out := make([]string, 0, len(origLines)+16)
	lastNoNewline := false
	cursor := 0

	for hi, h := range fp.Hunks {
		start := hunkStartIndex(h.OldStart, h.OldCount)
		if start < cursor {
			return nil, fmt.Errorf("hunk %d overlaps an earlier hunk", hi+1)
		}
		if start > len(origLines) {
			return nil, fmt.Errorf("hunk %d starts past end of file (line %d, file has %d lines)", hi+1, start+1, len(origLines))
		}
		for ; cursor < start; cursor++ {
			out = append(out, origLines[cursor])
			lastNoNewline = cursor == len(origLines)-1 && !origHasNewline
		}
		oldIdx := start
		newEmitted := 0
		for li, hl := range h.Lines {
			switch hl.Kind {
			case ' ':
				if oldIdx >= len(origLines) || origLines[oldIdx] != hl.Text {
					return nil, fmt.Errorf("hunk %d line %d context mismatch at file line %d", hi+1, li+1, oldIdx+1)
				}
				out = append(out, hl.Text)
				lastNoNewline = hl.NoNewline
				oldIdx++
				newEmitted++
			case '-':
				if oldIdx >= len(origLines) || origLines[oldIdx] != hl.Text {
					return nil, fmt.Errorf("hunk %d line %d removal mismatch at file line %d", hi+1, li+1, oldIdx+1)
				}
				oldIdx++
			case '+':
				out = append(out, hl.Text)
				lastNoNewline = hl.NoNewline
				newEmitted++
			default:
				return nil, fmt.Errorf("hunk %d has invalid line kind %q", hi+1, hl.Kind)
			}
		}
		if oldIdx-start != h.OldCount {
			return nil, fmt.Errorf("hunk %d removed/context line count mismatch", hi+1)
		}
		if newEmitted != h.NewCount {
			return nil, fmt.Errorf("hunk %d added/context line count mismatch", hi+1)
		}
		cursor = oldIdx
	}
	for ; cursor < len(origLines); cursor++ {
		out = append(out, origLines[cursor])
		lastNoNewline = cursor == len(origLines)-1 && !origHasNewline
	}
	if len(out) == 0 {
		return []byte{}, nil
	}
	content := strings.Join(out, "\n")
	if !lastNoNewline {
		content += "\n"
	}
	return []byte(content), nil
}

func splitFileLines(content string) ([]string, bool) {
	if content == "" {
		return nil, false
	}
	hasNewline := strings.HasSuffix(content, "\n")
	trimmed := content
	if hasNewline {
		trimmed = content[:len(content)-1]
	}
	if trimmed == "" {
		return []string{""}, hasNewline
	}
	return strings.Split(trimmed, "\n"), hasNewline
}

func ensureNoSymlinkPath(dst *os.Root, rel string) error {
	parts := strings.Split(rel, "/")
	cur := ""
	for i, part := range parts {
		if i == 0 {
			cur = part
		} else {
			cur += "/" + part
		}
		info, err := dst.Lstat(cur)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink components are not allowed")
		}
		if i < len(parts)-1 && !info.IsDir() {
			return fmt.Errorf("path component %q is not a directory", cur)
		}
	}
	return nil
}
