package project

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadWorkspaceFileConfinedAndHashed(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "workspace")
	if _, err := EnsureWorkspace(root); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "specs"), 0o755); err != nil {
		t.Fatal(err)
	}
	body := "openapi: 3.0.0\n"
	if err := os.WriteFile(filepath.Join(root, "specs", "openapi.yaml"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}

	input, err := ReadWorkspaceFile(root, "specs/openapi.yaml", WorkspaceReadOptions{MaxBytes: 1024})
	if err != nil {
		t.Fatalf("ReadWorkspaceFile: %v", err)
	}
	if input.Relative != "specs/openapi.yaml" || string(input.Data) != body || input.Size != int64(len(body)) {
		t.Fatalf("unexpected input: %+v", input)
	}
	sum := sha256.Sum256([]byte(body))
	if input.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("sha256 = %s", input.SHA256)
	}

	if _, err := ReadWorkspaceFile(root, "specs/../specs/openapi.yaml", WorkspaceReadOptions{}); err != nil {
		t.Fatalf("confined normalized path should be allowed: %v", err)
	}
}

func TestReadWorkspaceFileRefusesEscapesSymlinksCredentialsAndOversize(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "workspace")
	if _, err := EnsureWorkspace(root); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "big.yaml"), []byte(strings.Repeat("a", 64)), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "kestrel_deploy_key"), []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(dir, "outside.yaml")
	if err := os.WriteFile(outside, []byte("openapi: 3.0.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "link.yaml")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dir, filepath.Join(root, "linkdir")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "adir"), 0o755); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		path string
		opts WorkspaceReadOptions
		want string
	}{
		{"absolute", outside, WorkspaceReadOptions{}, "relative"},
		{"escape", "../outside.yaml", WorkspaceReadOptions{}, "escapes"},
		{"symlink file", "link.yaml", WorkspaceReadOptions{}, "symlink"},
		{"symlink dir", "linkdir/outside.yaml", WorkspaceReadOptions{}, "symlink"},
		{"credential file", "kestrel_deploy_key", WorkspaceReadOptions{}, "denied credential"},
		{"oversize", "big.yaml", WorkspaceReadOptions{MaxBytes: 10}, "read cap"},
		{"directory", "adir", WorkspaceReadOptions{}, "not a regular file"},
		{"missing", "missing.yaml", WorkspaceReadOptions{}, "stat"},
		{"empty", "   ", WorkspaceReadOptions{}, "invalid"},
	}
	for _, tc := range cases {
		_, err := ReadWorkspaceFile(root, tc.path, tc.opts)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: err = %v, want substring %q", tc.name, err, tc.want)
		}
	}

	// An explicit empty deny list disables only the credential check, not the
	// confinement, symlink or size guards.
	if _, err := ReadWorkspaceFile(root, "kestrel_deploy_key", WorkspaceReadOptions{DeniedPaths: []string{}}); err != nil {
		t.Fatalf("empty deny list should disable credential check: %v", err)
	}
	if _, err := ReadWorkspaceFile("", "x.yaml", WorkspaceReadOptions{}); err == nil {
		t.Fatal("empty workspace root should be refused")
	}
}
