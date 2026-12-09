package publication

import (
	"fmt"
	"sort"
	"strings"
)

// ValidatePartition checks that entries are a complete, exact partition of the
// expected paths: every expected path is present exactly once (no drops) and no
// entry names a path outside the expected set (no strays). Duplicates and
// omissions are both errors — a derived artifact set that silently loses or
// doubles a file is worse than a loud failure.
func ValidatePartition(entries []Entry, expected []string) error {
	counts := make(map[string]int, len(entries))
	for _, e := range entries {
		counts[e.Path]++
	}

	want := make(map[string]bool, len(expected))
	for _, p := range expected {
		clean, err := safeRelPath(p)
		if err != nil {
			return err
		}
		want[clean] = true
	}

	var dups, drops, strays []string
	for path, n := range counts {
		if n > 1 {
			dups = append(dups, path)
		}
		if !want[path] {
			strays = append(strays, path)
		}
	}
	for p := range want {
		if counts[p] == 0 {
			drops = append(drops, p)
		}
	}

	if len(dups) == 0 && len(drops) == 0 && len(strays) == 0 {
		return nil
	}
	sort.Strings(dups)
	sort.Strings(drops)
	sort.Strings(strays)

	var parts []string
	if len(drops) > 0 {
		parts = append(parts, "missing: "+strings.Join(drops, ", "))
	}
	if len(dups) > 0 {
		parts = append(parts, "duplicated: "+strings.Join(dups, ", "))
	}
	if len(strays) > 0 {
		parts = append(parts, "unexpected: "+strings.Join(strays, ", "))
	}
	return fmt.Errorf("publication: artifact set is not an exact partition (%s)", strings.Join(parts, "; "))
}
