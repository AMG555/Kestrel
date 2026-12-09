package publication

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func artifacts() map[string][]byte {
	return map[string][]byte{
		"report.md":      []byte("# Report\nno findings\n"),
		"findings.sarif": []byte(`{"version":"2.1.0"}`),
		"coverage.json":  []byte(`{"tested":3}`),
	}
}

func TestPublishThenVerify(t *testing.T) {
	dir := t.TempDir()
	m, adopted, err := Publish(dir, artifacts(), Options{Root: "engagement-x"})
	if err != nil {
		t.Fatalf("publish: %v", err)
	}
	if adopted {
		t.Fatal("first publish must not adopt")
	}
	if m.Digest == "" || len(m.Entries) != 3 {
		t.Fatalf("unexpected manifest: %+v", m)
	}
	if _, err := Verify(dir); err != nil {
		t.Fatalf("verify: %v", err)
	}
}

func TestPublishIsIdempotent(t *testing.T) {
	dir := t.TempDir()
	m1, _, err := Publish(dir, artifacts(), Options{})
	if err != nil {
		t.Fatalf("publish 1: %v", err)
	}
	m2, adopted, err := Publish(dir, artifacts(), Options{})
	if err != nil {
		t.Fatalf("publish 2: %v", err)
	}
	if !adopted {
		t.Fatal("byte-identical re-drive must adopt")
	}
	if m1.Digest != m2.Digest {
		t.Fatalf("digest changed: %s vs %s", m1.Digest, m2.Digest)
	}
}

func TestPublishConflictThenForce(t *testing.T) {
	dir := t.TempDir()
	if _, _, err := Publish(dir, artifacts(), Options{}); err != nil {
		t.Fatalf("publish: %v", err)
	}

	changed := artifacts()
	changed["coverage.json"] = []byte(`{"tested":99}`)

	_, _, err := Publish(dir, changed, Options{})
	var conflict *ConflictError
	if !errors.As(err, &conflict) {
		t.Fatalf("expected conflict error, got %v", err)
	}

	if _, adopted, err := Publish(dir, changed, Options{Force: true}); err != nil || adopted {
		t.Fatalf("forced publish should succeed and not adopt: adopted=%v err=%v", adopted, err)
	}
	if _, err := Verify(dir); err != nil {
		t.Fatalf("verify after force: %v", err)
	}
}

func TestVerifyDetectsTamper(t *testing.T) {
	dir := t.TempDir()
	if _, _, err := Publish(dir, artifacts(), Options{}); err != nil {
		t.Fatalf("publish: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "coverage.json"), []byte(`{"tested":999}`), 0o644); err != nil {
		t.Fatalf("tamper: %v", err)
	}
	if _, err := Verify(dir); err == nil {
		t.Fatal("expected verify to detect tampering")
	}
}

func TestPublishRejectsSymlinkDir(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "real")
	if err := os.Mkdir(real, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, _, err := Publish(link, artifacts(), Options{}); err == nil {
		t.Fatal("expected refusal to publish into a symlink dir")
	}
}

func TestSafeRelPathRejectsTraversal(t *testing.T) {
	for _, bad := range []string{"", "/abs/path", "../escape", "a/../../b"} {
		if _, err := safeRelPath(bad); err == nil {
			t.Errorf("safeRelPath(%q) should error", bad)
		}
	}
	for _, ok := range []string{"report.md", "sub/dir/x.json"} {
		if _, err := safeRelPath(ok); err != nil {
			t.Errorf("safeRelPath(%q) unexpected error: %v", ok, err)
		}
	}
}

func TestValidatePartition(t *testing.T) {
	entries := []Entry{{Path: "a"}, {Path: "b/c"}}
	if err := ValidatePartition(entries, []string{"a", "b/c"}); err != nil {
		t.Fatalf("exact partition should pass: %v", err)
	}
	if err := ValidatePartition(entries, []string{"a", "b/c", "missing"}); err == nil || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("expected drop error, got %v", err)
	}
	if err := ValidatePartition([]Entry{{Path: "a"}, {Path: "a"}}, []string{"a"}); err == nil || !strings.Contains(err.Error(), "duplicated") {
		t.Fatalf("expected duplicate error, got %v", err)
	}
	if err := ValidatePartition(entries, []string{"a"}); err == nil || !strings.Contains(err.Error(), "unexpected") {
		t.Fatalf("expected stray error, got %v", err)
	}
}

func TestScrubProducerIdentity(t *testing.T) {
	needle := "/home/analyst/engagements/acme"
	content := []byte(strings.Join([]string{
		"built at " + needle,
		"see " + "https://x.example/?dir=" + strings.ReplaceAll(needle, "/", "%2F"),
		`{"name":"` + needle + `"}`,
	}, "\n"))

	scrubbed, err := ScrubProducerIdentity(content, []string{needle})
	if err != nil {
		t.Fatalf("scrub: %v", err)
	}
	if strings.Contains(string(scrubbed), "/home/analyst") {
		t.Fatalf("raw needle survived:\n%s", scrubbed)
	}
	if strings.Contains(string(scrubbed), "%2Fhome") {
		t.Fatalf("encoded needle survived:\n%s", scrubbed)
	}
}
