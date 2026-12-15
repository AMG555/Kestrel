package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kestrel/internal/wordlist"
)

func TestWordlistsListShowAndExport(t *testing.T) {
	var buf bytes.Buffer
	if err := runWordlistsCommand(&buf, wordlistsCommandOptions{Action: "list"}); err != nil {
		t.Fatalf("list: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "paths-common") || !strings.Contains(out, "credentials") {
		t.Fatalf("list output is missing lists:\n%s", out)
	}

	buf.Reset()
	if err := runWordlistsCommand(&buf, wordlistsCommandOptions{Action: "list", JSON: true}); err != nil {
		t.Fatalf("list json: %v", err)
	}
	var listed struct {
		Count int `json:"count"`
		Lists []struct {
			Name    string `json:"name"`
			Entries int    `json:"entries"`
			SHA256  string `json:"sha256"`
		} `json:"lists"`
	}
	if err := json.Unmarshal(buf.Bytes(), &listed); err != nil {
		t.Fatalf("decode list json: %v", err)
	}
	all, err := wordlist.Lists()
	if err != nil {
		t.Fatalf("Lists: %v", err)
	}
	if listed.Count != len(all) || len(listed.Lists) != len(all) {
		t.Fatalf("listed %d/%d lists, want %d", listed.Count, len(listed.Lists), len(all))
	}
	for _, row := range listed.Lists {
		if row.Entries == 0 || len(row.SHA256) != 64 {
			t.Fatalf("list row is incomplete: %+v", row)
		}
	}

	buf.Reset()
	if err := runWordlistsCommand(&buf, wordlistsCommandOptions{
		Action: "show", Name: "paths-common", Query: "admin", Limit: 5, JSON: true,
	}); err != nil {
		t.Fatalf("show: %v", err)
	}
	var shown struct {
		Name     string   `json:"name"`
		Entries  []string `json:"entries"`
		Returned int      `json:"returned"`
	}
	if err := json.Unmarshal(buf.Bytes(), &shown); err != nil {
		t.Fatalf("decode show json: %v", err)
	}
	if shown.Name != "paths-common" || len(shown.Entries) == 0 || len(shown.Entries) > 5 {
		t.Fatalf("show = %+v", shown)
	}
	for _, entry := range shown.Entries {
		if !strings.Contains(strings.ToLower(entry), "admin") {
			t.Fatalf("show returned %q for query admin", entry)
		}
	}

	outDir := filepath.Join(t.TempDir(), "wordlists")
	buf.Reset()
	if err := runWordlistsCommand(&buf, wordlistsCommandOptions{Action: "export", Out: outDir}); err != nil {
		t.Fatalf("export: %v", err)
	}
	for _, list := range all {
		path := filepath.Join(outDir, list.Name+".txt")
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("export did not write %s: %v", path, err)
		}
	}
	if _, err := os.Stat(filepath.Join(outDir, "manifest.json")); err != nil {
		t.Fatalf("export did not write the manifest: %v", err)
	}
}

func TestWordlistsShowNeedsAKnownName(t *testing.T) {
	var buf bytes.Buffer
	if err := runWordlistsCommand(&buf, wordlistsCommandOptions{Action: "show"}); err == nil {
		t.Fatal("show without a name succeeded")
	}
	if err := runWordlistsCommand(&buf, wordlistsCommandOptions{Action: "show", Name: "nope"}); err == nil {
		t.Fatal("show with an unknown name succeeded")
	}
	if err := runWordlistsCommand(&buf, wordlistsCommandOptions{Action: "teleport"}); err == nil {
		t.Fatal("unknown action succeeded")
	}
}
