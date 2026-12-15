package wordlist

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestListsAreCurated pins the properties the scanners depend on: every list
// loads, names are unique, entries are unique and free of whitespace, and the
// declared digest matches the bytes that would be installed.
func TestListsAreCurated(t *testing.T) {
	lists, err := Lists()
	if err != nil {
		t.Fatalf("Lists: %v", err)
	}
	if len(lists) < 5 {
		t.Fatalf("bundled %d lists, want at least 5", len(lists))
	}
	seen := map[string]bool{}
	for _, list := range lists {
		if seen[list.Name] {
			t.Fatalf("duplicate list name %q", list.Name)
		}
		seen[list.Name] = true
		if list.Title == "" || list.Category == "" || list.Description == "" {
			t.Fatalf("list %q is missing metadata: %+v", list.Name, list)
		}
		if len(list.Entries) < 20 {
			t.Fatalf("list %q has only %d entries", list.Name, len(list.Entries))
		}
		entries := map[string]bool{}
		for _, entry := range list.Entries {
			if entry != strings.TrimSpace(entry) || entry == "" || strings.ContainsAny(entry, " \t") {
				t.Fatalf("list %q entry %q is not a bare word", list.Name, entry)
			}
			if entries[entry] {
				t.Fatalf("list %q repeats entry %q", list.Name, entry)
			}
			entries[entry] = true
		}
		if len(list.SHA256) != 64 {
			t.Fatalf("list %q digest %q is not a SHA-256", list.Name, list.SHA256)
		}
	}

	if _, err := Get("nope"); !errors.Is(err, ErrUnknown) {
		t.Fatalf("Get(unknown) err = %v, want ErrUnknown", err)
	}
}

func TestSelectFiltersAndCaps(t *testing.T) {
	entries, err := Select("paths-common", "admin", 0)
	if err != nil {
		t.Fatalf("Select: %v", err)
	}
	if len(entries) == 0 || len(entries) > DefaultLimit {
		t.Fatalf("filtered entries = %d, want 1..%d", len(entries), DefaultLimit)
	}
	for _, entry := range entries {
		if !strings.Contains(strings.ToLower(entry), "admin") {
			t.Fatalf("Select returned %q for query admin", entry)
		}
	}

	all, err := Select("paths-common", "", MaxLimit+500)
	if err != nil {
		t.Fatalf("Select all: %v", err)
	}
	if len(all) > MaxLimit {
		t.Fatalf("Select returned %d entries, above the %d cap", len(all), MaxLimit)
	}
	list, _ := Get("paths-common")
	if len(all) != min(len(list.Entries), MaxLimit) {
		t.Fatalf("Select all = %d, want %d", len(all), min(len(list.Entries), MaxLimit))
	}

	if _, err := Select("nope", "", 10); !errors.Is(err, ErrUnknown) {
		t.Fatalf("Select(unknown) err = %v", err)
	}
}

func TestLibraryDisabledWritesNothing(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "wordlists")
	lib := NewLibrary(false, dir)
	if lib.Enabled() {
		t.Fatal("disabled library reports enabled")
	}
	if _, err := lib.Install(); !errors.Is(err, ErrDisabled) {
		t.Fatalf("Install err = %v, want ErrDisabled", err)
	}
	if !strings.Contains(lib.Reason(), "disabled") {
		t.Fatalf("Reason = %q", lib.Reason())
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("disabled library created %q", dir)
	}
}

func TestLibraryInstallWritesVerifiableFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "wordlists")
	lib := NewLibrary(true, dir)
	installed, err := lib.Install()
	if err != nil {
		t.Fatalf("Install: %v", err)
	}
	if len(installed) != len(specs) {
		t.Fatalf("installed %d lists, want %d", len(installed), len(specs))
	}
	if lib.Reason() != "" {
		t.Fatalf("enabled library has reason %q", lib.Reason())
	}

	manifestPath := filepath.Join(dir, "manifest.json")
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	var manifest struct {
		Version int         `json:"version"`
		Lists   []Installed `json:"lists"`
	}
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatalf("parse manifest: %v", err)
	}
	if manifest.Version != 1 || len(manifest.Lists) != len(installed) {
		t.Fatalf("manifest = %+v", manifest)
	}

	for _, item := range installed {
		content, err := os.ReadFile(item.Path)
		if err != nil {
			t.Fatalf("read %s: %v", item.Name, err)
		}
		list, err := Get(item.Name)
		if err != nil {
			t.Fatalf("Get(%s): %v", item.Name, err)
		}
		want := strings.Join(list.Entries, "\n") + "\n"
		if string(content) != want {
			t.Fatalf("%s content does not match the embedded list", item.Name)
		}
		if item.Entries != len(list.Entries) {
			t.Fatalf("%s entries = %d, want %d", item.Name, item.Entries, len(list.Entries))
		}
		if item.SHA256 != list.SHA256 {
			t.Fatalf("%s digest = %s, want %s", item.Name, item.SHA256, list.SHA256)
		}
	}

	// A second call must not churn or fail; the same paths come back.
	again, err := lib.Install()
	if err != nil {
		t.Fatalf("second Install: %v", err)
	}
	if len(again) != len(installed) || again[0].Path != installed[0].Path {
		t.Fatalf("second Install = %+v", again)
	}
}

func TestParseEntriesRejectsWhitespaceAndEmptyFiles(t *testing.T) {
	if _, err := parseEntries("bad", []byte("ok\nnot ok\n")); err == nil {
		t.Fatal("entry with a space accepted")
	}
	if _, err := parseEntries("empty", []byte("\n \n")); err == nil {
		t.Fatal("empty list accepted")
	}
	entries, err := parseEntries("ok", []byte(" a\n\nb \n"))
	if err != nil {
		t.Fatalf("parseEntries: %v", err)
	}
	if len(entries) != 2 || entries[0] != "a" || entries[1] != "b" {
		t.Fatalf("entries = %v", entries)
	}
}
