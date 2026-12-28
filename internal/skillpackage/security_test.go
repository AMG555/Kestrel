package skillpackage_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kestrel/internal/skillpackage"
)

func TestSkillPackageRejectsTraversalAndSymlink(t *testing.T) {
	base := t.TempDir()
	skillsRoot := filepath.Join(base, "skills")
	if err := os.MkdirAll(filepath.Join(skillsRoot, "safe"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(skillsRoot, "safe", "SKILL.md"), []byte("---\nname: safe\ndescription: safe\n---\nbody\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "secret.txt"), []byte("top-secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "SKILL.md"), []byte("---\nname: parent\ndescription: parent\n---\nbody\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	for _, id := range []string{"", ".", "..", "../safe", "safe/sub", ".hidden", `..\safe`} {
		if _, err := skillpackage.ResolveSkillDir(skillsRoot, id); err == nil {
			t.Fatalf("ResolveSkillDir(%q) unexpectedly succeeded", id)
		}
		if _, err := skillpackage.ListPackageFiles(skillsRoot, id); err == nil {
			t.Fatalf("ListPackageFiles(%q) unexpectedly succeeded", id)
		}
		if _, err := skillpackage.ReadPackageFile(skillsRoot, id, "secret.txt", 0); err == nil {
			t.Fatalf("ReadPackageFile(%q) unexpectedly succeeded", id)
		}
		if err := skillpackage.WritePackageFile(skillsRoot, id, "secret.txt", []byte("pwn")); err == nil {
			t.Fatalf("WritePackageFile(%q) unexpectedly succeeded", id)
		}
		if _, err := skillpackage.LoadSkill(skillsRoot, id, skillpackage.LoadOptions{}); err == nil {
			t.Fatalf("LoadSkill(%q) unexpectedly succeeded", id)
		}
	}

	// The butler department read through a traversal must not leak parent files.
	if b, err := skillpackage.ReadPackageFile(skillsRoot, "..", "secret.txt", 0); err == nil && strings.Contains(string(b), "top-secret") {
		t.Fatalf("traversal leaked parent content: %q", b)
	}
	if b, err := os.ReadFile(filepath.Join(base, "secret.txt")); err != nil || string(b) != "top-secret" {
		t.Fatalf("parent file was modified: %q %v", b, err)
	}

	// A symlinked skill directory must not redirect reads outside the root.
	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "SKILL.md"), []byte("outside"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(skillsRoot, "linked")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := skillpackage.ReadPackageFile(skillsRoot, "linked", "SKILL.md", 0); err == nil {
		t.Fatal("ReadPackageFile followed a symlinked skill directory")
	}
	if _, err := skillpackage.LoadSkill(skillsRoot, "linked", skillpackage.LoadOptions{}); err == nil {
		t.Fatal("LoadSkill followed a symlinked skill directory")
	}

	// Legitimate skills still work.
	if got, err := skillpackage.ResolveSkillDir(skillsRoot, "safe"); err != nil || filepath.Base(got) != "safe" {
		t.Fatalf("ResolveSkillDir safe: %q %v", got, err)
	}
	if b, err := skillpackage.ReadPackageFile(skillsRoot, "safe", "SKILL.md", 0); err != nil || !strings.Contains(string(b), "name: safe") {
		t.Fatalf("ReadPackageFile safe: %q %v", b, err)
	}
}
