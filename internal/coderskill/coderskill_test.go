package coderskill

import (
	"os"
	"strings"
	"testing"

	"kestrel/internal/skillpackage"
)

func TestPacksParseAndMatchFrontMatter(t *testing.T) {
	packs := Packs()
	if len(packs) < 3 {
		t.Fatalf("expected at least 3 packs, got %d", len(packs))
	}
	seen := map[string]bool{}
	for _, p := range packs {
		if p.Name == "" {
			t.Fatal("pack with empty name")
		}
		if seen[p.Name] {
			t.Fatalf("duplicate pack %q", p.Name)
		}
		seen[p.Name] = true

		manifest, body, err := skillpackage.ParseSkillMD(p.Content)
		if err != nil {
			t.Fatalf("%s: parse SKILL.md: %v", p.Name, err)
		}
		if manifest.Name != p.Name {
			t.Fatalf("%s: front-matter name = %q, want the directory name", p.Name, manifest.Name)
		}
		if strings.TrimSpace(manifest.Description) != p.Description {
			t.Fatalf("%s: description drift between code and SKILL.md:\n code: %q\n file: %q",
				p.Name, p.Description, strings.TrimSpace(manifest.Description))
		}
		if p.Description == "" || strings.TrimSpace(body) == "" {
			t.Fatalf("%s: empty description or body", p.Name)
		}
	}

	names := Names()
	if len(names) != len(packs) {
		t.Fatalf("Names() = %v, want %d entries", names, len(packs))
	}
	for i := 1; i < len(names); i++ {
		if names[i-1] >= names[i] {
			t.Fatalf("Names() not sorted: %v", names)
		}
	}
}

func TestSelectAndLookup(t *testing.T) {
	all, err := Select(nil)
	if err != nil {
		t.Fatalf("Select(nil): %v", err)
	}
	if len(all) != len(Packs()) {
		t.Fatalf("Select(nil) returned %d packs, want %d", len(all), len(Packs()))
	}

	one, err := Select([]string{"kestrel-cli"})
	if err != nil || len(one) != 1 || one[0].Name != "kestrel-cli" {
		t.Fatalf("Select(kestrel-cli) = %#v, err %v", one, err)
	}

	if _, ok := Lookup("kestrel-cli"); !ok {
		t.Fatal("Lookup(kestrel-cli) missing")
	}
	if _, ok := Lookup("does-not-exist"); ok {
		t.Fatal("Lookup must reject an unknown pack")
	}
	if _, err := Select([]string{"does-not-exist"}); err == nil {
		t.Fatal("Select must reject an unknown pack")
	}
}

func TestInstallIdempotentAndForce(t *testing.T) {
	root := t.TempDir()
	p, ok := Lookup("kestrel-cli")
	if !ok {
		t.Fatal("kestrel-cli pack missing")
	}

	dest, changed, err := Install(p, root, false)
	if err != nil || !changed {
		t.Fatalf("first install: changed=%v err=%v", changed, err)
	}
	got, err := os.ReadFile(dest)
	if err != nil {
		t.Fatalf("read installed pack: %v", err)
	}
	if string(got) != string(p.Content) {
		t.Fatal("installed content does not match the pack bytes")
	}

	if _, changed, err := Install(p, root, false); err != nil || changed {
		t.Fatalf("second install must be a no-op: changed=%v err=%v", changed, err)
	}

	// A divergent file is refused without force and overwritten with it.
	if err := os.WriteFile(dest, []byte("tampered"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Install(p, root, false); err == nil {
		t.Fatal("a divergent install without force must error")
	}
	if _, changed, err := Install(p, root, true); err != nil || !changed {
		t.Fatalf("forced install: changed=%v err=%v", changed, err)
	}
	if got, _ := os.ReadFile(dest); string(got) != string(p.Content) {
		t.Fatal("forced install did not restore the pack bytes")
	}

	if _, _, err := Install(p, "", false); err == nil {
		t.Fatal("an empty install root must error")
	}
}
