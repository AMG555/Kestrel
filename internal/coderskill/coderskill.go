// Package coderskill ships ready-made Agent Skills (SKILL.md packs) that teach a
// coding assistant to drive Kestrel: run and diagnose the CLI, gate CI on the
// SARIF export, and read an assessment. The packs are distribution content, not
// runtime — Kestrel's own agent skills live in the repository's skills/ tree —
// so they are embedded here and a single binary can list, print or install them.
package coderskill

import (
	"bytes"
	_ "embed"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"kestrel/internal/atomicfile"
)

//go:embed packs/kestrel-cli/SKILL.md
var packKestrelCLI []byte

//go:embed packs/kestrel-ci/SKILL.md
var packKestrelCI []byte

//go:embed packs/kestrel-triage/SKILL.md
var packKestrelTriage []byte

// Pack is one installable SKILL.md pack. Content is the exact SKILL.md bytes
// that get written; Description mirrors the pack's front matter so it can be
// shown without re-parsing (a test asserts they stay in sync).
type Pack struct {
	Name        string
	Description string
	Content     []byte
}

var packs = []Pack{
	{
		Name:        "kestrel-cli",
		Description: "Run and diagnose the Kestrel CLI: doctor, preflight, the server, and machine-readable errors.",
		Content:     packKestrelCLI,
	},
	{
		Name:        "kestrel-ci",
		Description: "Gate a CI pipeline on Kestrel's SARIF export: thresholds, completeness, verified-only, and exit codes.",
		Content:     packKestrelCI,
	},
	{
		Name:        "kestrel-triage",
		Description: "Read a Kestrel assessment honestly: coverage provenance, unrated findings, staleness, verification verdicts, and suppressions.",
		Content:     packKestrelTriage,
	},
}

// Packs returns every embedded pack, sorted by name.
func Packs() []Pack {
	out := make([]Pack, len(packs))
	copy(out, packs)
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Names returns the sorted pack names.
func Names() []string {
	out := make([]string, 0, len(packs))
	for _, p := range Packs() {
		out = append(out, p.Name)
	}
	return out
}

// Lookup returns the named pack and whether it exists.
func Lookup(name string) (Pack, bool) {
	want := strings.TrimSpace(name)
	for _, p := range packs {
		if p.Name == want {
			return p, true
		}
	}
	return Pack{}, false
}

// Select returns the named packs in the order given. An empty names slice means
// every pack; an unknown name is an error that lists the valid names.
func Select(names []string) ([]Pack, error) {
	if len(names) == 0 {
		return Packs(), nil
	}
	out := make([]Pack, 0, len(names))
	for _, n := range names {
		p, ok := Lookup(n)
		if !ok {
			return nil, fmt.Errorf("unknown skill pack %q (want one of: %s)", strings.TrimSpace(n), strings.Join(Names(), ", "))
		}
		out = append(out, p)
	}
	return out, nil
}

// Install writes p as <skillsRoot>/<name>/SKILL.md. It is idempotent: an
// identical file is left untouched and reported as unchanged, while a different
// file is refused unless force is set. The write is atomic, so a crash never
// leaves a half-written skill. It returns the destination path and whether it
// changed the filesystem.
func Install(p Pack, skillsRoot string, force bool) (dest string, changed bool, err error) {
	root := strings.TrimSpace(skillsRoot)
	if root == "" {
		return "", false, fmt.Errorf("coderskill: empty install root")
	}
	dest = filepath.Join(root, p.Name, "SKILL.md")
	existing, readErr := os.ReadFile(dest)
	switch {
	case readErr == nil:
		if bytes.Equal(existing, p.Content) {
			return dest, false, nil
		}
		if !force {
			return dest, false, fmt.Errorf("coderskill: %s already exists and differs; pass -skills-force to overwrite", dest)
		}
	case !os.IsNotExist(readErr):
		return dest, false, fmt.Errorf("coderskill: read %s: %w", dest, readErr)
	}
	if err = os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return dest, false, fmt.Errorf("coderskill: create %s: %w", filepath.Dir(dest), err)
	}
	if err = atomicfile.WriteFile(dest, p.Content, 0o644); err != nil {
		return dest, false, fmt.Errorf("coderskill: write %s: %w", dest, err)
	}
	return dest, true, nil
}
