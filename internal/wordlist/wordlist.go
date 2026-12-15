// Package wordlist ships the small, curated wordlists Kestrel's scanners use
// when the host has no wordlists installed of its own.
//
// A gobuster, feroxbuster or dirsearch run needs a file path, not a database
// row, so the lists are ordinary plain-text files embedded in the binary and
// written to a directory on start-up when the feature is enabled. The content
// is curated here — one entry per line, no comments, no attribution comments
// that would be scanned as paths — and kept deliberately small: enough to find
// the obvious surface quickly, not a replacement for SecLists or a rules-based
// cracking run.
//
// The zero value is inert: with the library disabled nothing is written and no
// directory is created.
package wordlist

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"kestrel/internal/atomicfile"
)

//go:embed lists/*.txt
var bundled embed.FS

// ErrDisabled reports that the bundled wordlists are turned off by config, so
// nothing has been installed on disk.
var ErrDisabled = errors.New("bundled wordlists are disabled (set wordlists.enabled: true)")

// ErrUnknown reports a name that is not one of the bundled lists.
var ErrUnknown = errors.New("unknown bundled wordlist")

// List is one bundled wordlist with its curated entries.
type List struct {
	// Name is the stable identifier and the installed file's base name.
	Name string `json:"name"`
	// Title is a short human label.
	Title string `json:"title"`
	// Category groups lists by what they enumerate.
	Category string `json:"category"`
	// Description says what the list is for.
	Description string `json:"description"`
	// Entries are the wordlist's lines, in curated order.
	Entries []string `json:"-"`
	// SHA256 is the digest of the exact bytes installed, so an operator can
	// verify that the file a scanner read is the file this binary shipped.
	SHA256 string `json:"sha256"`
}

// spec declares one bundled file and its metadata. The entries are read from
// data/<file>; the metadata lives here so a list can be described without
// parsing itself.
var specs = []struct {
	name     string
	file     string
	title    string
	category string
	about    string
}{
	{
		name:     "paths-common",
		file:     "paths-common.txt",
		title:    "Common web paths",
		category: "paths",
		about:    "Directories, backup files, admin consoles and framework leftovers worth requesting on a web root.",
	},
	{
		name:     "api-paths-common",
		file:     "api-paths-common.txt",
		title:    "Common API paths",
		category: "paths",
		about:    "Versioned REST prefixes, auth and token endpoints, and documentation paths for API discovery.",
	},
	{
		name:     "subdomains-common",
		file:     "subdomains-common.txt",
		title:    "Common subdomains",
		category: "subdomains",
		about:    "Mail, VPN, CI, staging, monitoring and other host labels that commonly sit in front of an estate.",
	},
	{
		name:     "params-common",
		file:     "params-common.txt",
		title:    "Common parameter names",
		category: "params",
		about:    "Query and body parameter names for hidden-parameter discovery, including redirect and file primitives.",
	},
	{
		name:     "usernames-common",
		file:     "usernames-common.txt",
		title:    "Common usernames",
		category: "credentials",
		about:    "Service and default account names for login spraying and default-credential checks.",
	},
	{
		name:     "passwords-common",
		file:     "passwords-common.txt",
		title:    "Common passwords",
		category: "credentials",
		about:    "Weak and default passwords for a bounded credential check, smallest first.",
	},
}

var (
	loadOnce sync.Once
	loaded   []List
	loadErr  error
)

func load() ([]List, error) {
	loadOnce.Do(func() {
		loaded, loadErr = loadLists()
	})
	return loaded, loadErr
}

func loadLists() ([]List, error) {
	lists := make([]List, 0, len(specs))
	for _, spec := range specs {
		raw, err := bundled.ReadFile(filepath.ToSlash(filepath.Join("lists", spec.file)))
		if err != nil {
			return nil, fmt.Errorf("read bundled %s: %w", spec.file, err)
		}
		entries, err := parseEntries(spec.name, raw)
		if err != nil {
			return nil, err
		}
		// The digest covers the canonical bytes Install writes, not the embedded
		// file's incidental trailing newline, so an operator can hash the file
		// on disk and compare it with the manifest.
		sum := sha256.Sum256([]byte(strings.Join(entries, "\n") + "\n"))
		lists = append(lists, List{
			Name:        spec.name,
			Title:       spec.title,
			Category:    spec.category,
			Description: spec.about,
			Entries:     entries,
			SHA256:      hex.EncodeToString(sum[:]),
		})
	}
	sort.Slice(lists, func(i, j int) bool { return lists[i].Name < lists[j].Name })
	return lists, nil
}

// parseEntries splits a bundled file into entries. The files are curated, but a
// stray blank line or trailing space must not turn into a request for "/ ", so
// whitespace is trimmed and empty lines are dropped.
func parseEntries(name string, raw []byte) ([]string, error) {
	lines := strings.Split(string(raw), "\n")
	entries := make([]string, 0, len(lines))
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.ContainsAny(line, " \t") {
			return nil, fmt.Errorf("bundled wordlist %s has an entry with whitespace: %q", name, line)
		}
		entries = append(entries, line)
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("bundled wordlist %s is empty", name)
	}
	return entries, nil
}

// Lists returns every bundled list, sorted by name.
func Lists() ([]List, error) {
	lists, err := load()
	if err != nil {
		return nil, err
	}
	out := make([]List, len(lists))
	copy(out, lists)
	return out, nil
}

// Get returns one bundled list by name.
func Get(name string) (List, error) {
	name = strings.TrimSpace(name)
	lists, err := load()
	if err != nil {
		return List{}, err
	}
	for _, list := range lists {
		if list.Name == name {
			return list, nil
		}
	}
	return List{}, fmt.Errorf("%w: %q", ErrUnknown, name)
}

// Sampling defaults keep a single tool response readable; an agent that wants
// the whole list can export it or raise the limit.
const (
	DefaultLimit = 100
	MaxLimit     = 1000
)

// Select returns the entries of name that contain query, case-insensitively, up
// to limit. An empty query matches every entry. A non-positive limit means the
// default, and a limit above MaxLimit is capped so one call cannot dump a list
// into a model's context by accident.
func Select(name, query string, limit int) ([]string, error) {
	list, err := Get(name)
	if err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = DefaultLimit
	}
	if limit > MaxLimit {
		limit = MaxLimit
	}
	query = strings.ToLower(strings.TrimSpace(query))
	out := make([]string, 0, limit)
	for _, entry := range list.Entries {
		if query != "" && !strings.Contains(strings.ToLower(entry), query) {
			continue
		}
		out = append(out, entry)
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

// Installed describes one list written to disk.
type Installed struct {
	Name    string `json:"name"`
	Path    string `json:"path"`
	Entries int    `json:"entries"`
	SHA256  string `json:"sha256"`
}

// Library materializes the bundled lists into a directory so external tools can
// read them by path. It writes nothing while disabled.
type Library struct {
	enabled bool
	dir     string

	once      sync.Once
	installed []Installed
	err       error
}

// NewLibrary returns a library writing into dir. An empty dir means
// data/wordlists under the process's working directory.
func NewLibrary(enabled bool, dir string) *Library {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		dir = filepath.Join("data", "wordlists")
	}
	return &Library{enabled: enabled, dir: dir}
}

// Enabled reports whether the library is turned on.
func (l *Library) Enabled() bool {
	return l != nil && l.enabled
}

// Dir returns the directory the lists are written to.
func (l *Library) Dir() string {
	if l == nil {
		return ""
	}
	return l.dir
}

// Reason explains why the library is not usable, or returns an empty string
// when it is.
func (l *Library) Reason() string {
	if l == nil || !l.enabled {
		return ErrDisabled.Error()
	}
	if _, err := l.Install(); err != nil {
		return err.Error()
	}
	return ""
}

// Install writes every bundled list and a manifest into the library's
// directory, once per process, and returns what it wrote. It is idempotent:
// the bundled content is canonical and a stale or edited copy is replaced, so
// an upgrade cannot leave a scanner reading last version's entries.
func (l *Library) Install() ([]Installed, error) {
	if l == nil || !l.enabled {
		return nil, ErrDisabled
	}
	l.once.Do(func() {
		l.installed, l.err = l.install()
	})
	out := make([]Installed, len(l.installed))
	copy(out, l.installed)
	return out, l.err
}

func (l *Library) install() ([]Installed, error) {
	lists, err := Lists()
	if err != nil {
		return nil, err
	}
	dir, err := filepath.Abs(l.dir)
	if err != nil {
		return nil, fmt.Errorf("resolve wordlist directory %q: %w", l.dir, err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("create wordlist directory %q: %w", dir, err)
	}
	installed := make([]Installed, 0, len(lists))
	for _, list := range lists {
		path := filepath.Join(dir, list.Name+".txt")
		content := []byte(strings.Join(list.Entries, "\n") + "\n")
		if err := atomicfile.WriteFile(path, content, 0o644); err != nil {
			return nil, fmt.Errorf("write bundled wordlist %s: %w", list.Name, err)
		}
		installed = append(installed, Installed{
			Name:    list.Name,
			Path:    path,
			Entries: len(list.Entries),
			SHA256:  list.SHA256,
		})
	}
	manifest := struct {
		Version int         `json:"version"`
		Lists   []Installed `json:"lists"`
	}{Version: 1, Lists: installed}
	encoded, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode wordlist manifest: %w", err)
	}
	if err := atomicfile.WriteFile(filepath.Join(dir, "manifest.json"), append(encoded, '\n'), 0o644); err != nil {
		return nil, fmt.Errorf("write wordlist manifest: %w", err)
	}
	return installed, nil
}
