package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"kestrel/internal/clierr"
	"kestrel/internal/toolguard"
)

func newDiffScopeRepo(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not available")
	}
	dir := t.TempDir()
	runDiffScopeGit(t, dir, "-c", "init.defaultBranch=main", "init", "-q")
	runDiffScopeGit(t, dir, "config", "user.email", "test@example.com")
	runDiffScopeGit(t, dir, "config", "user.name", "Test")
	return dir
}

func runDiffScopeGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

func writeDiffScopeFileInRepo(t *testing.T, dir, rel, content string) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func commitDiffScopeRepo(t *testing.T, dir, msg string) string {
	t.Helper()
	runDiffScopeGit(t, dir, "add", "-A")
	runDiffScopeGit(t, dir, "commit", "-q", "-m", msg)
	cmd := exec.Command("git", "-C", dir, "rev-parse", "HEAD")
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}

func TestRunDiffScopeCommandResolvesChangedTargets(t *testing.T) {
	dir := newDiffScopeRepo(t)
	writeDiffScopeFileInRepo(t, dir, "public/index.php", "<?php echo 1;")
	writeDiffScopeFileInRepo(t, dir, "internal/secret.go", "package internal")
	base := commitDiffScopeRepo(t, dir, "base")

	writeDiffScopeFileInRepo(t, dir, "public/index.php", "<?php echo 2;")     // changed, served
	writeDiffScopeFileInRepo(t, dir, "public/app.js", "console.log(1)")       // added, served
	writeDiffScopeFileInRepo(t, dir, "internal/other.go", "package internal") // changed, not served
	commitDiffScopeRepo(t, dir, "head")

	var buf bytes.Buffer
	err := runDiffScopeCommand(&buf, diffScopeOptions{
		Repo:       dir,
		Base:       base,
		BaseURL:    "https://staging.example.com/app",
		WebRoot:    "public",
		Extensions: []string{"php", "js"},
		JSON:       true,
	})
	if err != nil {
		t.Fatalf("runDiffScopeCommand: %v", err)
	}
	var res diffScopeResult
	if err := json.Unmarshal(buf.Bytes(), &res); err != nil {
		t.Fatalf("decode: %v\n%s", err, buf.String())
	}
	if res.ChangedFiles != 3 {
		t.Fatalf("changed_files = %d, want 3", res.ChangedFiles)
	}
	want := []string{
		"https://staging.example.com/app/app.js",
		"https://staging.example.com/app/index.php",
	}
	if strings.Join(res.URLs, ",") != strings.Join(want, ",") {
		t.Fatalf("urls = %v, want %v", res.URLs, want)
	}

	// Text mode prints one URL per line plus a count header.
	buf.Reset()
	if err := runDiffScopeCommand(&buf, diffScopeOptions{
		Repo: dir, Base: base, BaseURL: "https://staging.example.com/app", WebRoot: "public", Extensions: []string{"php", "js"},
	}); err != nil {
		t.Fatalf("text mode: %v", err)
	}
	out := buf.String()
	for _, u := range want {
		if !strings.Contains(out, u) {
			t.Fatalf("text output missing %s:\n%s", u, out)
		}
	}
	if !strings.Contains(out, "2 changed target(s)") {
		t.Fatalf("text output missing count:\n%s", out)
	}
}

func TestRunDiffScopeCommandWritesScopeFile(t *testing.T) {
	dir := newDiffScopeRepo(t)
	writeDiffScopeFileInRepo(t, dir, "public/a.php", "<?php echo 1;")
	base := commitDiffScopeRepo(t, dir, "base")
	writeDiffScopeFileInRepo(t, dir, "public/a.php", "<?php echo 2;")
	commitDiffScopeRepo(t, dir, "head")

	scopePath := filepath.Join(t.TempDir(), "scope.yaml")
	var buf bytes.Buffer
	if err := runDiffScopeCommand(&buf, diffScopeOptions{
		Repo:       dir,
		Base:       base,
		BaseURL:    "https://staging.example.com",
		WebRoot:    "public",
		ScopeOut:   scopePath,
		TargetName: "PR 42",
		JSON:       true,
	}); err != nil {
		t.Fatalf("runDiffScopeCommand: %v", err)
	}

	policy, err := toolguard.LoadScopeFile(scopePath)
	if err != nil {
		t.Fatalf("written scope file does not load: %v", err)
	}
	if len(policy.InScopeURLs) != 1 || policy.InScopeURLs[0] != "https://staging.example.com/a.php" {
		t.Fatalf("in-scope urls = %v, want the changed target", policy.InScopeURLs)
	}
	if !policy.FailClosed || !policy.BlockCloudMetadata {
		t.Fatalf("written scope file must stay fail-closed: %+v", policy)
	}
	if policy.TargetName != "PR 42" {
		t.Fatalf("target name = %q, want PR 42", policy.TargetName)
	}

	var res diffScopeResult
	if err := json.Unmarshal(buf.Bytes(), &res); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if res.ScopeFile != scopePath {
		t.Fatalf("result scope_file = %q, want %q", res.ScopeFile, scopePath)
	}
}

func TestRunDiffScopeCommandRejectsBadInput(t *testing.T) {
	dir := newDiffScopeRepo(t)
	writeDiffScopeFileInRepo(t, dir, "a.txt", "x")
	commitDiffScopeRepo(t, dir, "base")

	cases := []struct {
		name string
		opts diffScopeOptions
	}{
		{"missing base", diffScopeOptions{Repo: dir, BaseURL: "https://example.com"}},
		{"missing base url", diffScopeOptions{Repo: dir, Base: "HEAD"}},
		{"non-git repo", diffScopeOptions{Repo: t.TempDir(), Base: "HEAD", BaseURL: "https://example.com"}},
		{"unknown base ref", diffScopeOptions{Repo: dir, Base: "no-such-ref", BaseURL: "https://example.com"}},
		{"relative base url", diffScopeOptions{Repo: dir, Base: "HEAD", BaseURL: "/relative"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			err := runDiffScopeCommand(&buf, tc.opts)
			if err == nil {
				t.Fatalf("expected an error, got output:\n%s", buf.String())
			}
			if clierr.CodeOf(err) != clierr.CodeUsage {
				t.Fatalf("error code = %q, want usage (%v)", clierr.CodeOf(err), err)
			}
		})
	}
}
