package project

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeSource(t *testing.T, dir, name, body string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatalf("write source: %v", err)
	}
	return path
}

func TestStageFileCopiesConfinedWithProvenance(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "workspace")
	src := writeSource(t, dir, "rockyou.txt", "password\n123456\n")

	staged, err := StageFile(src, root, StageOptions{})
	if err != nil {
		t.Fatalf("StageFile: %v", err)
	}
	if staged.Relative != "rockyou.txt" {
		t.Fatalf("relative = %q, want rockyou.txt", staged.Relative)
	}
	got, err := os.ReadFile(staged.Destination)
	if err != nil {
		t.Fatalf("read staged: %v", err)
	}
	if string(got) != "password\n123456\n" {
		t.Fatalf("staged content = %q", got)
	}
	want := sha256.Sum256([]byte("password\n123456\n"))
	if staged.SHA256 != hex.EncodeToString(want[:]) {
		t.Fatalf("sha256 = %q, want %q", staged.SHA256, hex.EncodeToString(want[:]))
	}
	if staged.Size != int64(len("password\n123456\n")) {
		t.Fatalf("size = %d", staged.Size)
	}
	if !strings.HasPrefix(staged.Destination, root+string(filepath.Separator)) {
		t.Fatalf("destination %q not under workspace %q", staged.Destination, root)
	}

	manifest, err := ReadStagedManifest(root)
	if err != nil {
		t.Fatalf("ReadStagedManifest: %v", err)
	}
	if len(manifest) != 1 || manifest[0].SHA256 != staged.SHA256 {
		t.Fatalf("manifest = %+v", manifest)
	}
}

func TestStageFileSubdirectoryName(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "workspace")
	src := writeSource(t, dir, "spec.yaml", "openapi: 3.0.0\n")

	staged, err := StageFile(src, root, StageOptions{Name: "wordlists/spec.yaml"})
	if err != nil {
		t.Fatalf("StageFile: %v", err)
	}
	if staged.Relative != "wordlists/spec.yaml" {
		t.Fatalf("relative = %q", staged.Relative)
	}
	if _, err := os.Stat(filepath.Join(root, "wordlists", "spec.yaml")); err != nil {
		t.Fatalf("staged file missing: %v", err)
	}
}

func TestStageFileRefusesEscape(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "workspace")
	src := writeSource(t, dir, "a.txt", "x")

	for _, name := range []string{"../escape.txt", "..", "sub/../../escape.txt", filepath.Join(dir, "abs.txt")} {
		if _, err := StageFile(src, root, StageOptions{Name: name}); err == nil {
			t.Fatalf("name %q should have been refused", name)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "escape.txt")); !os.IsNotExist(err) {
		t.Fatalf("a stage escaped the workspace")
	}
}

func TestStageFileRefusesSymlinkComponent(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "workspace")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatalf("mkdir root: %v", err)
	}
	outside := filepath.Join(dir, "outside")
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatalf("mkdir outside: %v", err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "link")); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	src := writeSource(t, dir, "a.txt", "x")

	if _, err := StageFile(src, root, StageOptions{Name: "link/a.txt"}); err == nil {
		t.Fatal("staging through a symlinked directory should be refused")
	}
	if _, err := os.Stat(filepath.Join(outside, "a.txt")); !os.IsNotExist(err) {
		t.Fatal("a stage followed a symlink out of the workspace")
	}
}

func TestStageFileRefusesDeniedCredentialPath(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "workspace")
	src := writeSource(t, dir, "kestrel_deploy_key", "PRIVATE KEY")

	// The default deny list covers **/kestrel_deploy_key anywhere.
	if _, err := StageFile(src, root, StageOptions{}); err == nil {
		t.Fatal("staging a denied credential path should be refused")
	}
	// An explicit empty list disables the credential check.
	staged, err := StageFile(src, root, StageOptions{DeniedPaths: []string{}, Name: "deploy_key.bak"})
	if err != nil {
		t.Fatalf("explicit empty deny list should allow: %v", err)
	}
	if staged.Name != "deploy_key.bak" {
		t.Fatalf("name = %q", staged.Name)
	}
}

func TestStageFileSizeCap(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "workspace")
	src := writeSource(t, dir, "big.txt", strings.Repeat("a", 100))

	if _, err := StageFile(src, root, StageOptions{MaxBytes: 10}); err == nil {
		t.Fatal("a source over the cap should be refused")
	}
	if _, err := StageFile(src, root, StageOptions{MaxBytes: 1000}); err != nil {
		t.Fatalf("a source under the cap should stage: %v", err)
	}
}

func TestStageFileForceSemantics(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "workspace")
	src := writeSource(t, dir, "a.txt", "first")

	if _, err := StageFile(src, root, StageOptions{Name: "target.txt"}); err != nil {
		t.Fatalf("first stage: %v", err)
	}
	if _, err := StageFile(src, root, StageOptions{Name: "target.txt"}); err == nil {
		t.Fatal("re-staging without force should be refused")
	}
	if err := os.WriteFile(src, []byte("second"), 0o644); err != nil {
		t.Fatalf("rewrite source: %v", err)
	}
	staged, err := StageFile(src, root, StageOptions{Name: "target.txt", Force: true})
	if err != nil {
		t.Fatalf("forced re-stage: %v", err)
	}
	got, _ := os.ReadFile(staged.Destination)
	if string(got) != "second" {
		t.Fatalf("forced stage content = %q", got)
	}
	// Both stagings are recorded so the history is not lost.
	manifest, err := ReadStagedManifest(root)
	if err != nil {
		t.Fatalf("ReadStagedManifest: %v", err)
	}
	if len(manifest) != 2 {
		t.Fatalf("manifest entries = %d, want 2", len(manifest))
	}
}

func TestStageFileRejectsNonRegularSource(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "workspace")
	if _, err := StageFile(dir, root, StageOptions{}); err == nil {
		t.Fatal("a directory source should be refused")
	}
	if _, err := StageFile(filepath.Join(dir, "missing.txt"), root, StageOptions{}); err == nil {
		t.Fatal("a missing source should be refused")
	}
}

func TestReadStagedManifestMissingIsEmpty(t *testing.T) {
	root := filepath.Join(t.TempDir(), "workspace")
	manifest, err := ReadStagedManifest(root)
	if err != nil {
		t.Fatalf("missing manifest should not error: %v", err)
	}
	if len(manifest) != 0 {
		t.Fatalf("manifest = %+v, want empty", manifest)
	}
}
