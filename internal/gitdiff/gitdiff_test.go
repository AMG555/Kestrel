package gitdiff

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"
)

func gitAvailable(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not available")
	}
}

func newTestRepo(t *testing.T) string {
	t.Helper()
	gitAvailable(t)
	dir := t.TempDir()
	runGit(t, dir, "-c", "init.defaultBranch=main", "init", "-q")
	runGit(t, dir, "config", "user.email", "test@example.com")
	runGit(t, dir, "config", "user.name", "Test")
	return dir
}

func runGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return string(out)
}

func writeFile(t *testing.T, dir, rel, content string) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func commitAll(t *testing.T, dir, msg string) string {
	t.Helper()
	runGit(t, dir, "add", "-A")
	runGit(t, dir, "commit", "-q", "-m", msg)
	return trimNewline(runGit(t, dir, "rev-parse", "HEAD"))
}

func trimNewline(s string) string {
	for len(s) > 0 && (s[len(s)-1] == '\n' || s[len(s)-1] == '\r') {
		s = s[:len(s)-1]
	}
	return s
}

func TestChangedFilesFromBase(t *testing.T) {
	dir := newTestRepo(t)
	writeFile(t, dir, "public/a.php", "<?php echo 1;")
	writeFile(t, dir, "README.md", "base")
	base := commitAll(t, dir, "base")

	writeFile(t, dir, "public/a.php", "<?php echo 2;")                 // modified
	writeFile(t, dir, "public/b.php", "<?php echo 3;")                 // added
	writeFile(t, dir, "public/c.txt", "note")                          // added
	if err := os.Remove(filepath.Join(dir, "README.md")); err != nil { // deleted -> excluded
		t.Fatal(err)
	}
	commitAll(t, dir, "changes")

	got, err := ChangedFiles(context.Background(), dir, base, "")
	if err != nil {
		t.Fatalf("ChangedFiles: %v", err)
	}
	want := []string{"public/a.php", "public/b.php", "public/c.txt"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("changed files = %v, want %v", got, want)
	}

	// An explicit head ref produces the same set.
	gotHead, err := ChangedFiles(context.Background(), dir, base, "HEAD")
	if err != nil {
		t.Fatalf("ChangedFiles(HEAD): %v", err)
	}
	if !reflect.DeepEqual(gotHead, want) {
		t.Fatalf("changed files with explicit head = %v, want %v", gotHead, want)
	}
}

func TestChangedFilesErrors(t *testing.T) {
	ctx := context.Background()
	if _, err := ChangedFiles(ctx, "", "HEAD", ""); err == nil {
		t.Fatal("empty repo should error")
	}
	if _, err := ChangedFiles(ctx, filepath.Join(t.TempDir(), "missing"), "HEAD", ""); err == nil {
		t.Fatal("missing repo should error")
	}
	if _, err := ChangedFiles(ctx, t.TempDir(), "HEAD", ""); err == nil {
		t.Fatal("non-git directory should error")
	}

	dir := newTestRepo(t)
	writeFile(t, dir, "a.txt", "x")
	commitAll(t, dir, "base")
	if _, err := ChangedFiles(ctx, dir, "no-such-ref", ""); err == nil {
		t.Fatal("unknown base ref should error")
	}
	if _, err := ChangedFiles(ctx, dir, "", ""); err == nil {
		t.Fatal("empty base ref should error")
	}
}

func TestTargetURLsMapsRootAndFilters(t *testing.T) {
	files := []string{
		"public/a.php",
		"public/nested/b.js",
		"public/notes.md", // filtered out by extension
		"internal/c.php",  // outside the served root
	}
	targets, err := TargetURLs(files, Options{
		BaseURL:    "https://staging.example.com/app",
		WebRoot:    "public",
		Extensions: []string{"php", ".js"},
	})
	if err != nil {
		t.Fatalf("TargetURLs: %v", err)
	}
	want := []string{
		"https://staging.example.com/app/a.php",
		"https://staging.example.com/app/nested/b.js",
	}
	if !reflect.DeepEqual(targets, want) {
		t.Fatalf("targets = %v, want %v", targets, want)
	}
}

func TestTargetURLsDeduplicatesAndRejectsEscapes(t *testing.T) {
	files := []string{
		"a.php",
		"a.php", // duplicate
		"../etc/passwd",
		"/abs/path.php",
		"./b.php",
	}
	targets, err := TargetURLs(files, Options{BaseURL: "https://host.example"})
	if err != nil {
		t.Fatalf("TargetURLs: %v", err)
	}
	want := []string{"https://host.example/a.php", "https://host.example/b.php"}
	if !reflect.DeepEqual(targets, want) {
		t.Fatalf("targets = %v, want %v", targets, want)
	}
}

func TestTargetURLsRequiresAbsoluteBaseURL(t *testing.T) {
	for _, bad := range []string{"", "example.com", "/relative/path"} {
		if _, err := TargetURLs([]string{"a.php"}, Options{BaseURL: bad}); err == nil {
			t.Fatalf("base URL %q should be rejected", bad)
		}
	}
}

func TestTargetURLsEmptyIsNotAnError(t *testing.T) {
	targets, err := TargetURLs(nil, Options{BaseURL: "https://host.example"})
	if err != nil || len(targets) != 0 {
		t.Fatalf("no files should yield no targets and no error, got %v, %v", targets, err)
	}
}
