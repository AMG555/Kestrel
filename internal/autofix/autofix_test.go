package autofix

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kestrel/internal/toolsandbox"
)

func resetSandbox(t *testing.T) {
	t.Helper()
	prev := toolsandbox.Configured()
	if err := toolsandbox.Configure(toolsandbox.Policy{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = toolsandbox.Configure(prev) })
}

func writeFile(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestValidateRoot(t *testing.T) {
	valid := t.TempDir()
	got, err := ValidateRoot(valid)
	if err != nil || got == "" {
		t.Fatalf("valid root rejected: %q %v", got, err)
	}
	file := filepath.Join(valid, "file.txt")
	writeFile(t, valid, "file.txt", "x")
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(valid, link); err != nil {
		t.Fatal(err)
	}
	for name, root := range map[string]string{
		"empty":   "   ",
		"root":    string(os.PathSeparator),
		"file":    file,
		"link":    link,
		"missing": filepath.Join(valid, "missing"),
	} {
		if _, err := ValidateRoot(root); err == nil {
			t.Fatalf("%s root %q accepted", name, root)
		}
	}
}

func TestParsePatchValidModifyAndCreate(t *testing.T) {
	diff := `diff --git a/app.txt b/app.txt
--- a/app.txt
+++ b/app.txt
@@ -1,3 +1,3 @@
 line1
-old
+new
 line3
@@ -5,2 +5,2 @@
 line5
-old5
\ No newline at end of file
+new5
\ No newline at end of file
--- /dev/null
+++ b/new file.txt
@@ -0,0 +1,2 @@
+brand new
+second line
`
	patches, err := ParsePatch(diff, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	if len(patches) != 2 {
		t.Fatalf("patches = %d, want 2", len(patches))
	}
	if patches[0].Path != "app.txt" || patches[0].Create || len(patches[0].Hunks) != 2 {
		t.Fatalf("unexpected first patch: %+v", patches[0])
	}
	if patches[0].AddedLines != 2 || patches[0].RemovedLines != 2 {
		t.Fatalf("line counts = +%d -%d", patches[0].AddedLines, patches[0].RemovedLines)
	}
	if patches[1].Path != "new file.txt" || !patches[1].Create || len(patches[1].Hunks) != 1 {
		t.Fatalf("unexpected create patch: %+v", patches[1])
	}
}

func TestParsePatchRejectsUnsafeAndMalformed(t *testing.T) {
	cases := map[string]string{
		"empty":          "   \n",
		"absolute":       "--- /etc/passwd\n+++ /etc/passwd\n@@ -1 +1 @@\n-x\n+y\n",
		"traversal":      "--- a/../secret\n+++ b/../secret\n@@ -1 +1 @@\n-x\n+y\n",
		"backslash":      "--- a\\secret\n+++ a\\secret\n@@ -1 +1 @@\n-x\n+y\n",
		"drive":          "--- C:/x\n+++ C:/x\n@@ -1 +1 @@\n-x\n+y\n",
		"tilde":          "--- ~/.bashrc\n+++ ~/.bashrc\n@@ -1 +1 @@\n-x\n+y\n",
		"excluded dir":   "--- a/.git/config\n+++ b/.git/config\n@@ -1 +1 @@\n-x\n+y\n",
		"excluded file":  "--- a/.env\n+++ b/.env\n@@ -1 +1 @@\n-x\n+y\n",
		"private key":    "--- a/id_rsa\n+++ b/id_rsa\n@@ -1 +1 @@\n-x\n+y\n",
		"deletion":       "--- a/app.txt\n+++ /dev/null\n@@ -1 +0,0 @@\n-x\n",
		"rename":         "--- a/app.txt\n+++ b/other.txt\n@@ -1 +1 @@\n-x\n+y\n",
		"binary":         "Binary files a/x and b/x differ\n",
		"combined":       "--- a/x\n+++ b/x\n@@@ -1,1 -1,1 +1,1 @@@\n-x\n+y\n",
		"bad header":     "--- a/x\n+++ b/x\n@@ -1 +1\n-x\n+y\n",
		"too few":        "--- a/x\n+++ b/x\n@@ -1,2 +1,2 @@\n-x\n+y\n",
		"too many":       "--- a/x\n+++ b/x\n@@ -1 +1 @@\n a\n-x\n+y\n",
		"empty context":  "--- a/x\n+++ b/x\n@@ -1,2 +1,2 @@\n\n-y\n+z\n",
		"no hunks":       "--- a/x\n+++ b/x\n",
		"overlap":        "--- a/x\n+++ b/x\n@@ -1,3 +1,3 @@\n-a\n-b\n-c\n+A\n+B\n+C\n@@ -2,2 +2,2 @@\n-b\n-c\n+Q\n+R\n",
		"out of order":   "--- a/x\n+++ b/x\n@@ -5 +5 @@\n-x\n+y\n@@ -1 +1 @@\n-a\n+b\n",
		"dup file":       "--- a/x\n+++ b/x\n@@ -1 +1 @@\n-x\n+y\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n-x\n+z\n",
		"create context": "--- /dev/null\n+++ b/x\n@@ -0,0 +1,1 @@\n context\n",
		"no newline dup": "--- a/x\n+++ b/x\n@@ -1 +1 @@\n-x\n\\ No newline at end of file\n\\ No newline at end of file\n+y\n",
		"bad prefix":     "--- a/x\n+++ b/x\n@@ -1 +1 @@\n?x\n+y\n",
	}
	for name, diff := range cases {
		if _, err := ParsePatch(diff, DefaultLimits()); err == nil {
			t.Errorf("%s: patch accepted", name)
		}
	}
}

func TestParsePatchEnforcesLimits(t *testing.T) {
	limits := DefaultLimits()
	limits.MaxFiles = 1
	twoFiles := "--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-a\n+b\n--- a/b.txt\n+++ b/b.txt\n@@ -1 +1 @@\n-a\n+b\n"
	if _, err := ParsePatch(twoFiles, limits); err == nil {
		t.Fatal("file limit not enforced")
	}
	limits = DefaultLimits()
	limits.MaxChangedLines = 2
	if _, err := ParsePatch("--- a/x\n+++ b/x\n@@ -1,2 +1,2 @@\n-a\n-b\n+c\n+d\n", limits); err == nil {
		t.Fatal("changed-line limit not enforced")
	}
	limits = DefaultLimits()
	limits.MaxHunksPerFile = 1
	if _, err := ParsePatch("--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n@@ -3 +3 @@\n-c\n+d\n", limits); err == nil {
		t.Fatal("hunk limit not enforced")
	}
	limits = DefaultLimits()
	limits.MaxPatchBytes = 20
	if _, err := ParsePatch("--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n", limits); err == nil {
		t.Fatal("byte limit not enforced")
	}
	if _, err := ParsePatch("--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n", Limits{MaxFiles: -1}); err == nil {
		t.Fatal("negative limit accepted")
	}
}

func TestApplyHunksNewlineSemantics(t *testing.T) {
	patches, err := ParsePatch("--- a/x\n+++ b/x\n@@ -1,2 +1,2 @@\n-a\n-b\n+c\n+d\n", DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	got, err := applyHunks([]byte("a\nb\n"), patches[0])
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "c\nd\n" {
		t.Fatalf("got %q", got)
	}
	patches, err = ParsePatch("--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n\\ No newline at end of file\n+b\n\\ No newline at end of file\n", DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	got, err = applyHunks([]byte("a"), patches[0])
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "b" {
		t.Fatalf("no-newline result = %q", got)
	}
	// Deleting the unterminated final line leaves the preceding newline intact.
	patches, err = ParsePatch("--- a/x\n+++ b/x\n@@ -1,2 +1,1 @@\n a\n-b\n\\ No newline at end of file\n", DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	got, err = applyHunks([]byte("a\nb"), patches[0])
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "a\n" {
		t.Fatalf("delete-tail result = %q", got)
	}
	// Inserting into an empty file and creating a file.
	patches, err = ParsePatch("--- /dev/null\n+++ b/n\n@@ -0,0 +1,2 @@\n+one\n+two\n", DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	got, err = applyHunks(nil, patches[0])
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "one\ntwo\n" {
		t.Fatalf("create result = %q", got)
	}
	// Context mismatch fails loudly.
	patches, err = ParsePatch("--- a/x\n+++ b/x\n@@ -1 +1 @@\n-wrong\n+right\n", DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := applyHunks([]byte("actual\n"), patches[0]); err == nil {
		t.Fatal("context mismatch accepted")
	}
	if _, err := applyHunks([]byte("x\x00y"), patches[0]); err == nil {
		t.Fatal("binary content accepted")
	}
}

func TestProposeKeepsSourceImmutableAndRedacts(t *testing.T) {
	resetSandbox(t)
	root := t.TempDir()
	writeFile(t, root, "app.txt", "line1\nold\nline3\n")
	writeFile(t, root, "sub/keep.txt", "keep\n")
	writeFile(t, root, ".env", "DB_PASSWORD=supersecret999\n")
	outside := t.TempDir()
	writeFile(t, outside, "secret.txt", "outside\n")
	if err := os.Symlink(filepath.Join(outside, "secret.txt"), filepath.Join(root, "link.txt")); err != nil {
		t.Fatal(err)
	}
	tmpParent := t.TempDir()
	t.Setenv("TMPDIR", tmpParent)

	diff := "--- a/app.txt\n+++ b/app.txt\n@@ -1,3 +1,3 @@\n line1\n-old\n+password = \"supersecret123\"\n line3\n--- /dev/null\n+++ b/created.txt\n@@ -0,0 +1,1 @@\n+hello\n"
	res, err := Propose(context.Background(), Options{Root: root, Diff: diff})
	if err != nil {
		t.Fatal(err)
	}
	if !res.ProposalOnly || res.SourceTreeMutated {
		t.Fatalf("provenance flags wrong: %+v", res)
	}
	if res.Stats.FilesChanged != 2 || res.Stats.FilesCreated != 1 || res.Stats.AddedLines != 2 || res.Stats.RemovedLines != 1 {
		t.Fatalf("unexpected stats: %+v", res.Stats)
	}
	if strings.Contains(res.Diff, "supersecret123") || !strings.Contains(res.Diff, "[redacted]") {
		t.Fatalf("diff not redacted: %q", res.Diff)
	}
	if res.Verification.Status != "not_configured" || res.Verification.Ran || res.Verification.CommandsRun != 0 {
		t.Fatalf("unexpected verification: %+v", res.Verification)
	}
	orig, err := os.ReadFile(filepath.Join(root, "app.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(orig) != "line1\nold\nline3\n" {
		t.Fatalf("source tree mutated: %q", orig)
	}
	if _, err := os.Stat(filepath.Join(root, "created.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("created file leaked into source tree: %v", err)
	}
	for _, ch := range res.Files {
		if ch.Action == "modify" {
			if ch.Path != "app.txt" || ch.OldSHA256 == "" || ch.NewSHA256 == "" || ch.OldSHA256 == ch.NewSHA256 {
				t.Fatalf("bad change metadata: %+v", ch)
			}
			wantOld := sha256.Sum256([]byte("line1\nold\nline3\n"))
			if ch.OldSHA256 != hex.EncodeToString(wantOld[:]) {
				t.Fatalf("old sha mismatch: %s", ch.OldSHA256)
			}
		}
	}
	entries, err := os.ReadDir(tmpParent)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("disposable directory not cleaned up: %v", entries)
	}
}

func TestProposeRejectsCreationOnExistingAndMissingTargetAndSymlink(t *testing.T) {
	resetSandbox(t)
	root := t.TempDir()
	writeFile(t, root, "exists.txt", "x\n")
	outside := t.TempDir()
	writeFile(t, outside, "secret.txt", "outside\n")
	if err := os.Symlink(filepath.Join(outside, "secret.txt"), filepath.Join(root, "link.txt")); err != nil {
		t.Fatal(err)
	}
	if _, err := Propose(context.Background(), Options{Root: root, Diff: "--- /dev/null\n+++ b/exists.txt\n@@ -0,0 +1 @@\n+y\n"}); err == nil {
		t.Fatal("create over existing accepted")
	}
	if _, err := Propose(context.Background(), Options{Root: root, Diff: "--- a/missing.txt\n+++ b/missing.txt\n@@ -1 +1 @@\n-x\n+y\n"}); err == nil {
		t.Fatal("missing target accepted")
	}
	if _, err := Propose(context.Background(), Options{Root: root, Diff: "--- a/link.txt\n+++ b/link.txt\n@@ -1 +1 @@\n-outside\n+changed\n"}); err == nil {
		t.Fatal("symlink target accepted")
	}
}

func TestProposeRunsAllowlistedTestsWithScrubbedEnvAndBounds(t *testing.T) {
	resetSandbox(t)
	root := t.TempDir()
	writeFile(t, root, "app.txt", "old\n")
	diff := "--- a/app.txt\n+++ b/app.txt\n@@ -1 +1 @@\n-old\n+new\n"
	t.Setenv("KESTREL_TEST_SECRET", "leakme-not-in-env")
	allowed := []string{
		"grep -q new app.txt",
		"exit 3",
		`sh -c 'echo password=supersecret999; echo "$KESTREL_TEST_SECRET"; echo "$HOME"'`,
		"sleep 5",
		`awk 'BEGIN{for(i=0;i<20000;i++)printf "a"}'`,
	}
	res, err := Propose(context.Background(), Options{
		Root:           root,
		Diff:           diff,
		TestCommands:   allowed,
		RequestedTests: allowed,
		CommandTimeout: 200 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Verification.Status != "failed" || !res.Verification.Ran || res.Verification.CommandsRun != len(allowed) {
		t.Fatalf("verification summary = %+v", res.Verification)
	}
	if len(res.Verification.Tests) != len(allowed) {
		t.Fatalf("tests = %d", len(res.Verification.Tests))
	}
	t0 := res.Verification.Tests[0]
	if !t0.Passed || t0.ExitCode != 0 {
		t.Fatalf("passing test = %+v", t0)
	}
	if t1 := res.Verification.Tests[1]; t1.Passed || t1.ExitCode != 3 {
		t.Fatalf("failing test = %+v", t1)
	}
	t2 := res.Verification.Tests[2]
	if strings.Contains(t2.Output, "supersecret999") || strings.Contains(t2.Output, "leakme-not-in-env") {
		t.Fatalf("secret leaked in output: %q", t2.Output)
	}
	if !strings.Contains(t2.Output, "[redacted]") {
		t.Fatalf("expected redaction marker: %q", t2.Output)
	}
	// HOME must be the disposable scratch directory, not the source root.
	if strings.Contains(t2.Output, root) {
		t.Fatalf("HOME leaked source root: %q", t2.Output)
	}
	t3 := res.Verification.Tests[3]
	if !t3.TimedOut || t3.Passed || t3.ExitCode != -1 || t3.DurationMS > 3000 {
		t.Fatalf("timeout test = %+v", t3)
	}
	t4 := res.Verification.Tests[4]
	if !t4.OutputTruncated || len(t4.Output) > MaxCommandOutputBytes {
		t.Fatalf("output bound not enforced: len=%d truncated=%v", len(t4.Output), t4.OutputTruncated)
	}
	// Requested commands must be in the operator allowlist.
	if _, err := Propose(context.Background(), Options{
		Root: root, Diff: diff, TestCommands: []string{"true"}, RequestedTests: []string{"rm -rf /"},
	}); err == nil {
		t.Fatal("non-allowlisted test command accepted")
	}
	// No configured tests stays not_configured, never claims verification.
	resNoTests, err := Propose(context.Background(), Options{Root: root, Diff: diff, TestCommands: nil})
	if err != nil {
		t.Fatal(err)
	}
	if resNoTests.Verification.Status != "not_configured" || resNoTests.Verification.Ran {
		t.Fatalf("no-tests verification = %+v", resNoTests.Verification)
	}
	// Invalid operator allowlist entries are rejected.
	if _, err := ValidateTestCommands([]string{"ok", ""}); err == nil {
		t.Fatal("empty allowlist entry accepted")
	}
	if _, err := ValidateTestCommands([]string{"a\nb"}); err == nil {
		t.Fatal("multiline allowlist entry accepted")
	}
	tooMany := make([]string, MaxTestCommands+1)
	for i := range tooMany {
		tooMany[i] = "true"
	}
	if _, err := ValidateTestCommands(tooMany); err == nil {
		t.Fatal("too many allowlist entries accepted")
	}
}

func TestProposeTreeBounds(t *testing.T) {
	resetSandbox(t)
	root := t.TempDir()
	big := filepath.Join(root, "big.bin")
	f, err := os.Create(big)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(MaxSourceFileBytes + 1); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	_, err = Propose(context.Background(), Options{Root: root, Diff: "--- /dev/null\n+++ b/new.txt\n@@ -0,0 +1 @@\n+x\n"})
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversized source file accepted: %v", err)
	}
}

func TestRedactTextAndTruncate(t *testing.T) {
	in := "password = \"supersecret123\"\n" +
		"Authorization: Bearer abcdefghijklmnop\n" +
		"https://user:pass@example.test/path\n" +
		"token ghp_" + strings.Repeat("A", 40) + "\n" +
		"-----BEGIN RSA " + "PRIVATE KEY-----\nMIIEow\n" + "-----END RSA " + "PRIVATE KEY-----\n" +
		"clean\x1b[31mtext\x00\n"
	out := RedactText(in)
	for _, leaked := range []string{"supersecret123", "abcdefghijklmnop", "user:pass", "ghp_", "MIIEow", "\x1b", "\x00"} {
		if strings.Contains(out, leaked) {
			t.Fatalf("redaction leaked %q: %q", leaked, out)
		}
	}
	if !strings.Contains(out, "clean") || !strings.Contains(out, "text") {
		t.Fatalf("redaction dropped normal text: %q", out)
	}
	multi := "héllo"
	cut := truncateUTF8(multi, 2)
	if len(cut) > 2 || !strings.HasPrefix(multi, cut) {
		t.Fatalf("truncateUTF8 split rune: %q", cut)
	}
}

func FuzzParsePatch(f *testing.F) {
	f.Add("--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n")
	f.Add("--- /dev/null\n+++ b/new\n@@ -0,0 +1,1 @@\n+hello\n")
	f.Add("@@ -1 +1 @@\n-x\n+y\n")
	f.Fuzz(func(t *testing.T, diff string) {
		if len(diff) > 64*1024 {
			return
		}
		patches, err := ParsePatch(diff, DefaultLimits())
		if err != nil {
			return
		}
		for _, fp := range patches {
			if fp.Path == "" || strings.HasPrefix(fp.Path, "/") || strings.Contains(fp.Path, "\\") || strings.Contains(fp.Path, "..") {
				t.Fatalf("parsed unsafe path %q", fp.Path)
			}
		}
	})
}
