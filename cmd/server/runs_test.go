package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kestrel/internal/clierr"
	"kestrel/internal/publication"
	"kestrel/internal/runbrowser"
)

// publishRun publishes a minimal run bundle under dir with an evidence summary
// and assessment, so the `runs` command has something realistic to discover.
func publishRun(t *testing.T, dir, project string, complete bool) {
	t.Helper()
	evidence, err := json.Marshal(map[string]any{
		"project":          project,
		"findings":         4,
		"findings_unrated": 1,
		"verdicts":         map[string]int{"confirmed": 4},
	})
	if err != nil {
		t.Fatal(err)
	}
	assessment, err := json.Marshal(map[string]any{
		"complete": complete,
		"reasons":  []map[string]any{{"code": "tool_timeout", "count": 1}},
	})
	if err != nil {
		t.Fatal(err)
	}
	artifacts := map[string][]byte{
		"report.md":       []byte("# Report\n"),
		"evidence.json":   append(evidence, '\n'),
		"assessment.json": append(assessment, '\n'),
	}
	if _, _, err := publication.Publish(dir, artifacts, publication.Options{Root: project}); err != nil {
		t.Fatalf("publish: %v", err)
	}
}

func TestRunRunsListFindsBundle(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	publishRun(t, filepath.Join(root, "run-1"), "acme", true)

	var out bytes.Buffer
	if err := runRunsCommand(&out, runsCommandOptions{Action: "list", Dir: root}); err != nil {
		t.Fatalf("list: %v", err)
	}
	got := out.String()
	for _, want := range []string{"run-1", "[ok]", "project=acme", "files=3", "assessment=complete", "findings=4 (1 unrated)"} {
		if !strings.Contains(got, want) {
			t.Fatalf("list output missing %q:\n%s", want, got)
		}
	}
}

func TestRunRunsListMarksIncomplete(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	publishRun(t, filepath.Join(root, "run-2"), "acme", false)

	var out bytes.Buffer
	if err := runRunsCommand(&out, runsCommandOptions{Action: "list", Dir: root}); err != nil {
		t.Fatalf("list: %v", err)
	}
	got := out.String()
	if !strings.Contains(got, "assessment=incomplete") || !strings.Contains(got, "tool_timeout") {
		t.Fatalf("incomplete bundle not called out:\n%s", got)
	}
}

func TestRunRunsListJSON(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	publishRun(t, filepath.Join(root, "run-3"), "acme", true)

	var out bytes.Buffer
	if err := runRunsCommand(&out, runsCommandOptions{Action: "list", Dir: root, JSON: true}); err != nil {
		t.Fatalf("list json: %v", err)
	}
	var runs []runbrowser.Run
	if err := json.Unmarshal(out.Bytes(), &runs); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(runs) != 1 || !runs[0].Verified || runs[0].Project != "acme" {
		t.Fatalf("runs = %+v", runs)
	}
}

func TestRunRunsListEmpty(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	if err := runRunsCommand(&out, runsCommandOptions{Action: "list", Dir: t.TempDir()}); err != nil {
		t.Fatalf("list: %v", err)
	}
	if !strings.Contains(out.String(), "No exported run bundles") {
		t.Fatalf("empty listing: %s", out.String())
	}
}

func TestRunRunsHTMLToFileAndStdout(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	publishRun(t, filepath.Join(root, "run-4"), "acme", true)
	dest := filepath.Join(t.TempDir(), "runs.html")

	var out bytes.Buffer
	if err := runRunsCommand(&out, runsCommandOptions{Action: "html", Dir: root, Out: dest}); err != nil {
		t.Fatalf("html: %v", err)
	}
	page, err := os.ReadFile(dest)
	if err != nil {
		t.Fatalf("read page: %v", err)
	}
	if !strings.Contains(string(page), "<!doctype html>") || !strings.Contains(string(page), "acme") {
		t.Fatalf("page content: %s", page)
	}
	if !strings.Contains(out.String(), "Wrote run browser") {
		t.Fatalf("confirmation missing: %s", out.String())
	}

	out.Reset()
	if err := runRunsCommand(&out, runsCommandOptions{Action: "html", Dir: root}); err != nil {
		t.Fatalf("html stdout: %v", err)
	}
	if !strings.Contains(out.String(), "<!doctype html>") {
		t.Fatalf("stdout page: %s", out.String())
	}
}

func TestRunRunsCommandErrors(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	if err := runRunsCommand(&out, runsCommandOptions{Action: "frob"}); err == nil || clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("unknown action: want usage, got %v", err)
	}
	out.Reset()
	if err := runRunsCommand(&out, runsCommandOptions{Action: "list", Dir: filepath.Join(t.TempDir(), "missing")}); err == nil || clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("missing dir: want usage, got %v", err)
	}
}
