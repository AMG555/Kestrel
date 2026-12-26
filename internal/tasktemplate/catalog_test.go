package tasktemplate

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func writeOperatorFile(t *testing.T, dir string, tmpl Template) {
	t.Helper()
	raw, err := json.Marshal(tmpl)
	if err != nil {
		t.Fatalf("marshal template: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, tmpl.ID+".json"), append(raw, '\n'), 0o644); err != nil {
		t.Fatalf("write template: %v", err)
	}
}

func TestCatalogListingAndIsolation(t *testing.T) {
	catalog := BuiltinCatalog()
	all := catalog.Templates()
	if len(all) != len(BuiltinIDs()) {
		t.Fatalf("Templates length = %d, want %d", len(all), len(BuiltinIDs()))
	}
	if filtered, err := catalog.List("web"); err != nil {
		t.Fatalf("List(web): %v", err)
	} else if len(filtered) != 1 || filtered[0].ID != "web-app-baseline" {
		t.Fatalf("List(web) = %#v", filtered)
	}
	if _, err := catalog.List("nope"); err == nil || !strings.Contains(err.Error(), "unknown task template category") {
		t.Fatalf("List(nope) error = %v", err)
	}
	if empty, err := catalog.List(""); err != nil || len(empty) != len(all) {
		t.Fatalf("List(empty) = %d, %v", len(empty), err)
	}
	if _, ok := catalog.Get("missing-task"); ok {
		t.Fatal("Get(missing-task) succeeded")
	}
	if catalog.IsOperator("web-app-baseline") {
		t.Fatal("builtin reported as operator template")
	}
	if catalog.IsOperator("missing-task") {
		t.Fatal("missing template reported as operator template")
	}

	summaries := catalog.CategorySummaries()
	if len(summaries) != len(Categories()) {
		t.Fatalf("summaries = %d, want %d", len(summaries), len(Categories()))
	}
	total := 0
	for _, summary := range summaries {
		total += summary.Count
		if summary.Count != len(summary.TemplateIDs) {
			t.Fatalf("summary count mismatch: %#v", summary)
		}
		if summary.TemplateIDs == nil {
			t.Fatalf("summary template ids must be an empty slice, not nil: %#v", summary)
		}
	}
	if total != len(all) {
		t.Fatalf("category total = %d, want %d", total, len(all))
	}

	// Returned templates are copies; mutating them does not modify the catalog.
	tmpl, _ := catalog.Get("recon-surface")
	if len(tmpl.Tags) == 0 || len(tmpl.RecommendedTools) == 0 || len(tmpl.Relations) == 0 {
		t.Fatalf("expected builtin recon-surface to have slices: %#v", tmpl)
	}
	tmpl.Tags[0] = "mutated"
	tmpl.RecommendedTools[0] = "mutated"
	tmpl.Relations[0].Target = "mutated"
	fresh, _ := catalog.Get("recon-surface")
	if fresh.Tags[0] == "mutated" || fresh.RecommendedTools[0] == "mutated" || fresh.Relations[0].Target == "mutated" {
		t.Fatal("Get exposes catalog internals")
	}
	all[0].Title = "mutated"
	if _, still := catalog.Get(all[0].ID); !still || catalog.Templates()[0].Title == "mutated" {
		t.Fatal("Templates exposes catalog internals")
	}
}

func TestLoadCatalogWithOperatorDirectory(t *testing.T) {
	if got, err := LoadCatalog(""); err != nil || len(got.Templates()) != len(BuiltinIDs()) {
		t.Fatalf("LoadCatalog(empty) = %d, %v", len(got.Templates()), err)
	}
	dir := t.TempDir()
	extra := minimalTemplate("custom-web")
	extra.Tags = []string{"custom"}
	extra.Relations = []Relation{
		{Kind: RelationPrerequisite, Target: "recon-surface"},
		{Kind: RelationFollowUp, Target: "custom-triage"},
	}
	extra2 := minimalTemplate("custom-triage")
	extra2.Category = "triage"
	extra2.Relations = []Relation{{Kind: RelationPrerequisite, Target: "custom-web"}}
	writeOperatorFile(t, dir, extra)
	writeOperatorFile(t, dir, extra2)

	catalog, err := LoadCatalog(dir)
	if err != nil {
		t.Fatalf("LoadCatalog(dir): %v", err)
	}
	if len(catalog.Templates()) != len(BuiltinIDs())+2 {
		t.Fatalf("catalog size = %d, want %d", len(catalog.Templates()), len(BuiltinIDs())+2)
	}
	if !catalog.IsOperator("custom-web") || !catalog.IsOperator("custom-triage") || catalog.IsOperator("web-app-baseline") {
		t.Fatal("operator flags incorrect")
	}
	if got, ok := catalog.Get("custom-web"); !ok || got.Title != "Task custom-web" {
		t.Fatalf("Get(custom-web) = %#v, %v", got, ok)
	}
	web, err := catalog.List("web")
	if err != nil {
		t.Fatal(err)
	}
	if len(web) != 2 {
		t.Fatalf("List(web) = %d, want 2", len(web))
	}
	for _, summary := range catalog.CategorySummaries() {
		if summary.Category.ID == "triage" {
			found := false
			for _, id := range summary.TemplateIDs {
				if id == "custom-triage" {
					found = true
				}
			}
			if !found {
				t.Fatalf("custom-triage missing from triage summary: %#v", summary)
			}
		}
	}
}

func TestLoadCatalogRejectsMalformedOperatorDirectories(t *testing.T) {
	newDirWithFile := func(t *testing.T, name string, content []byte) string {
		t.Helper()
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, name), content, 0o644); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	validJSON := func(tmpl Template) []byte {
		raw, err := json.Marshal(tmpl)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	cases := []struct {
		name    string
		setup   func(t *testing.T) string
		wantSub string
	}{
		{
			name: "missing directory",
			setup: func(t *testing.T) string {
				return filepath.Join(t.TempDir(), "does-not-exist")
			},
			wantSub: "does not exist",
		},
		{
			name: "path is a file",
			setup: func(t *testing.T) string {
				dir := t.TempDir()
				path := filepath.Join(dir, "not-a-dir")
				if err := os.WriteFile(path, []byte("x"), 0o644); err != nil {
					t.Fatal(err)
				}
				return path
			},
			wantSub: "not a directory",
		},
		{
			name: "directory is a symlink",
			setup: func(t *testing.T) string {
				real := t.TempDir()
				link := filepath.Join(t.TempDir(), "link")
				if err := os.Symlink(real, link); err != nil {
					t.Skipf("symlink unavailable: %v", err)
				}
				return link
			},
			wantSub: "must not be a symlink",
		},
		{
			name: "file is a symlink",
			setup: func(t *testing.T) string {
				dir := t.TempDir()
				target := filepath.Join(t.TempDir(), "target.json")
				if err := os.WriteFile(target, validJSON(minimalTemplate("symlinked-task")), 0o644); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, filepath.Join(dir, "symlinked-task.json")); err != nil {
					t.Skipf("symlink unavailable: %v", err)
				}
				return dir
			},
			wantSub: "symlink",
		},
		{
			name: "subdirectory",
			setup: func(t *testing.T) string {
				dir := t.TempDir()
				if err := os.Mkdir(filepath.Join(dir, "nested"), 0o755); err != nil {
					t.Fatal(err)
				}
				return dir
			},
			wantSub: "subdirectory",
		},
		{
			name: "non json file",
			setup: func(t *testing.T) string {
				return newDirWithFile(t, "README.md", []byte("hello"))
			},
			wantSub: "regular .json",
		},
		{
			name: "hidden json file",
			setup: func(t *testing.T) string {
				return newDirWithFile(t, ".hidden.json", validJSON(minimalTemplate("hidden-task")))
			},
			wantSub: "regular .json",
		},
		{
			name: "oversized file",
			setup: func(t *testing.T) string {
				return newDirWithFile(t, "big-task.json", make([]byte, MaxTemplateFileSize+1))
			},
			wantSub: "exceeds",
		},
		{
			name: "invalid json",
			setup: func(t *testing.T) string {
				return newDirWithFile(t, "bad-task.json", []byte("{"))
			},
			wantSub: "invalid",
		},
		{
			name: "unknown field",
			setup: func(t *testing.T) string {
				raw := validJSON(minimalTemplate("bad-task"))
				raw = append(raw[:len(raw)-1], []byte(`,"unexpected":true}`)...)
				return newDirWithFile(t, "bad-task.json", raw)
			},
			wantSub: "invalid",
		},
		{
			name: "filename mismatch",
			setup: func(t *testing.T) string {
				return newDirWithFile(t, "wrong-name.json", validJSON(minimalTemplate("right-name")))
			},
			wantSub: "must be named",
		},
		{
			name: "builtin id collision",
			setup: func(t *testing.T) string {
				return newDirWithFile(t, "recon-surface.json", validJSON(minimalTemplate("recon-surface")))
			},
			wantSub: "duplicated",
		},
		{
			name: "unknown relation target",
			setup: func(t *testing.T) string {
				tmpl := minimalTemplate("broken-task")
				tmpl.Relations = []Relation{{Kind: RelationRelated, Target: "missing-task"}}
				return newDirWithFile(t, "broken-task.json", validJSON(tmpl))
			},
			wantSub: "unknown template",
		},
		{
			name: "ordering cycle",
			setup: func(t *testing.T) string {
				dir := t.TempDir()
				a := minimalTemplate("cycle-a")
				a.Relations = []Relation{{Kind: RelationFollowUp, Target: "cycle-b"}}
				b := minimalTemplate("cycle-b")
				b.Relations = []Relation{{Kind: RelationFollowUp, Target: "cycle-a"}}
				writeOperatorFile(t, dir, a)
				writeOperatorFile(t, dir, b)
				return dir
			},
			wantSub: "cycle",
		},
		{
			name: "too many files",
			setup: func(t *testing.T) string {
				dir := t.TempDir()
				for i := 0; i < MaxTemplates-len(BuiltinIDs())+1; i++ {
					writeOperatorFile(t, dir, minimalTemplate("extra-"+strconv.Itoa(i)))
				}
				return dir
			},
			wantSub: "exceed",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := tc.setup(t)
			_, err := LoadCatalog(dir)
			if err == nil {
				t.Fatal("LoadCatalog accepted malformed directory")
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.wantSub)
			}
		})
	}
}
