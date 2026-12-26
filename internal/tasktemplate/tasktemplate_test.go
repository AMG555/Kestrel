package tasktemplate

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kestrel/internal/playbook"
	"kestrel/internal/scanmode"
	"kestrel/internal/wordlist"

	"gopkg.in/yaml.v3"
)

// TestBuiltinCatalogIntegrity pins the shipped catalog against the real tool
// recipe, wordlist, playbook and scan-mode registries so a rename or removal
// cannot leave a dangling recommendation, and verifies the relation graph is
// closed and acyclic.
func TestBuiltinCatalogIntegrity(t *testing.T) {
	catalog := BuiltinCatalog()
	templates := catalog.Templates()
	if len(templates) < 8 {
		t.Fatalf("builtin catalog has %d templates, want at least 8", len(templates))
	}
	if issues := ValidateSet(templates); len(issues) > 0 {
		t.Fatalf("builtin catalog invalid: %s", strings.Join(issues, ";\n"))
	}

	// Pin the sorted built-in id list so removals and accidental additions are
	// deliberate decisions reflected in tests and docs.
	wantIDs := []string{
		"api-surface-review",
		"cloud-posture-review",
		"findings-triage",
		"identity-boundary-review",
		"network-exposure-review",
		"recon-surface",
		"regression-retest",
		"source-code-review",
		"web-app-baseline",
	}
	gotIDs := BuiltinIDs()
	if strings.Join(gotIDs, ",") != strings.Join(wantIDs, ",") {
		t.Fatalf("builtin ids = %v, want %v", gotIDs, wantIDs)
	}
	for i, tmpl := range templates {
		if i > 0 && templates[i-1].ID >= tmpl.ID {
			t.Fatalf("builtin templates are not sorted: %q before %q", templates[i-1].ID, tmpl.ID)
		}
		if _, ok := LookupCategory(tmpl.Category); !ok {
			t.Fatalf("template %q has unknown category %q", tmpl.ID, tmpl.Category)
		}
	}

	toolNames := loadToolRecipeNames(t)
	if len(toolNames) < 50 {
		t.Fatalf("parsed only %d tool recipes from tools/*.yaml, want at least 50", len(toolNames))
	}
	wordlists, err := wordlist.Lists()
	if err != nil {
		t.Fatalf("wordlist.Lists: %v", err)
	}
	wordlistNames := make(map[string]bool, len(wordlists))
	for _, list := range wordlists {
		wordlistNames[list.Name] = true
	}
	playbooks := make(map[string]bool)
	for _, name := range playbook.Names() {
		playbooks[name] = true
	}

	for _, tmpl := range templates {
		for _, tool := range tmpl.RecommendedTools {
			if !toolNames[tool] {
				t.Errorf("template %q recommends unknown tool recipe %q", tmpl.ID, tool)
			}
		}
		for _, list := range tmpl.RecommendedWordlists {
			if !wordlistNames[list] {
				t.Errorf("template %q recommends unknown wordlist %q", tmpl.ID, list)
			}
		}
		if tmpl.Playbook != "" {
			if !playbooks[tmpl.Playbook] {
				t.Errorf("template %q names unknown playbook %q", tmpl.ID, tmpl.Playbook)
			}
		}
		if tmpl.ScanMode != "" && !scanmode.IsDepth(scanmode.Mode(tmpl.ScanMode)) {
			t.Errorf("template %q names non-depth scan mode %q", tmpl.ID, tmpl.ScanMode)
		}
		for _, rel := range tmpl.Relations {
			if _, ok := catalog.Get(rel.Target); !ok {
				t.Errorf("template %q relates to unknown target %q", tmpl.ID, rel.Target)
			}
		}
	}
}

func loadToolRecipeNames(t *testing.T) map[string]bool {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join("..", "..", "tools", "*.yaml"))
	if err != nil || len(matches) == 0 {
		t.Fatalf("tools/*.yaml not found: %v", err)
	}
	names := make(map[string]bool, len(matches))
	for _, path := range matches {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
		var doc struct {
			Name string `yaml:"name"`
		}
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		if strings.TrimSpace(doc.Name) == "" {
			t.Fatalf("recipe %s has no name", path)
		}
		names[doc.Name] = true
	}
	return names
}

func TestCategoriesAreClosedAndStable(t *testing.T) {
	cats := Categories()
	if len(cats) != 9 {
		t.Fatalf("category count = %d, want 9", len(cats))
	}
	seen := map[string]bool{}
	for _, cat := range cats {
		if !isKebabID(cat.ID) {
			t.Errorf("category id %q is not kebab-case", cat.ID)
		}
		if cat.Title == "" || cat.Summary == "" {
			t.Errorf("category %q missing title or summary", cat.ID)
		}
		if seen[cat.ID] {
			t.Errorf("duplicate category %q", cat.ID)
		}
		seen[cat.ID] = true
		if got, ok := LookupCategory(cat.ID); !ok || got.ID != cat.ID {
			t.Errorf("LookupCategory(%q) = %+v, %v", cat.ID, got, ok)
		}
	}
	if len(CategoryIDs()) != len(cats) {
		t.Fatalf("CategoryIDs length mismatch")
	}
	if _, ok := LookupCategory("unknown"); ok {
		t.Fatal("LookupCategory(unknown) succeeded")
	}
	// Returned slices are copies.
	cats[0].ID = "mutated"
	if Categories()[0].ID == "mutated" {
		t.Fatal("Categories exposes its backing slice")
	}
}

func TestValidateTemplateRejectsMalformedFields(t *testing.T) {
	valid := Template{
		ID:                   "sample-task",
		Title:                "Sample task",
		Category:             "web",
		Summary:              "A short summary.",
		Instruction:          "Do the authorized thing.\nKeep it bounded.",
		Tags:                 []string{"web", "assessment"},
		RecommendedTools:     []string{"nmap", "http-framework-test"},
		RecommendedWordlists: []string{"paths-common"},
		Playbook:             "web-assessment",
		ScanMode:             "standard",
		Relations:            []Relation{{Kind: RelationRelated, Target: "recon-surface"}},
	}
	if issues := ValidateTemplate(valid); len(issues) > 0 {
		t.Fatalf("valid template rejected: %v", issues)
	}

	longTitle := strings.Repeat("a", MaxTitleChars+1)
	longSummary := strings.Repeat("a", MaxSummaryChars+1)
	longInstruction := strings.Repeat("a", MaxInstructionChars+1)
	manyTools := make([]string, MaxRecommendedEntries+1)
	for i := range manyTools {
		manyTools[i] = "tool-" + strings.Repeat("a", i+1)
	}
	manyRelations := make([]Relation, MaxRelations+1)
	for i := range manyRelations {
		manyRelations[i] = Relation{Kind: RelationRelated, Target: "another-task"}
	}

	cases := []struct {
		name   string
		mutate func(*Template)
		want   string
	}{
		{"uppercase id", func(tmpl *Template) { tmpl.ID = "Bad-ID" }, "kebab-case"},
		{"one char id", func(tmpl *Template) { tmpl.ID = "a" }, "kebab-case"},
		{"leading dash id", func(tmpl *Template) { tmpl.ID = "-abc" }, "kebab-case"},
		{"trailing dash id", func(tmpl *Template) { tmpl.ID = "abc-" }, "kebab-case"},
		{"empty title", func(tmpl *Template) { tmpl.Title = "" }, "title"},
		{"title whitespace", func(tmpl *Template) { tmpl.Title = " leading" }, "title"},
		{"title newline", func(tmpl *Template) { tmpl.Title = "a\nb" }, "title"},
		{"title too long", func(tmpl *Template) { tmpl.Title = longTitle }, "title"},
		{"unknown category", func(tmpl *Template) { tmpl.Category = "social" }, "category"},
		{"empty summary", func(tmpl *Template) { tmpl.Summary = " " }, "summary"},
		{"summary too long", func(tmpl *Template) { tmpl.Summary = longSummary }, "summary"},
		{"summary newline", func(tmpl *Template) { tmpl.Summary = "a\nb" }, "summary"},
		{"empty instruction", func(tmpl *Template) { tmpl.Instruction = "" }, "instruction"},
		{"instruction control", func(tmpl *Template) { tmpl.Instruction = "bad\x01char" }, "instruction"},
		{"instruction too long", func(tmpl *Template) { tmpl.Instruction = longInstruction }, "instruction"},
		{"too many tags", func(tmpl *Template) {
			tmpl.Tags = []string{}
			for i := 0; i < MaxTags+1; i++ {
				tmpl.Tags = append(tmpl.Tags, "tag-"+strings.Repeat("a", i+1))
			}
		}, "tags"},
		{"invalid tag", func(tmpl *Template) { tmpl.Tags = []string{"BadTag"} }, "tag"},
		{"long tag", func(tmpl *Template) { tmpl.Tags = []string{strings.Repeat("a", MaxTagChars+1)} }, "tag"},
		{"duplicate tag", func(tmpl *Template) { tmpl.Tags = []string{"web", "web"} }, "tags repeats"},
		{"invalid tool", func(tmpl *Template) { tmpl.RecommendedTools = []string{"Bad Tool"} }, "recommended_tools"},
		{"duplicate tool", func(tmpl *Template) { tmpl.RecommendedTools = []string{"nmap", "nmap"} }, "recommended_tools repeats"},
		{"too many tools", func(tmpl *Template) { tmpl.RecommendedTools = manyTools }, "recommended_tools has"},
		{"invalid wordlist", func(tmpl *Template) { tmpl.RecommendedWordlists = []string{"../etc/passwd"} }, "recommended_wordlists"},
		{"duplicate wordlist", func(tmpl *Template) {
			tmpl.RecommendedWordlists = []string{"paths-common", "paths-common"}
		}, "recommended_wordlists repeats"},
		{"invalid playbook", func(tmpl *Template) { tmpl.Playbook = "Not A Playbook" }, "playbook"},
		{"invalid scan mode", func(tmpl *Template) { tmpl.ScanMode = "turbo" }, "scan_mode"},
		{"diff scan mode not allowed", func(tmpl *Template) { tmpl.ScanMode = "diff" }, "scan_mode"},
		{"invalid relation kind", func(tmpl *Template) {
			tmpl.Relations = []Relation{{Kind: "blocks", Target: "other-task"}}
		}, "relation kind"},
		{"invalid relation target", func(tmpl *Template) {
			tmpl.Relations = []Relation{{Kind: RelationRelated, Target: "Other_Task"}}
		}, "relation target"},
		{"self relation", func(tmpl *Template) {
			tmpl.Relations = []Relation{{Kind: RelationRelated, Target: tmpl.ID}}
		}, "cannot relate to itself"},
		{"duplicate relation", func(tmpl *Template) {
			tmpl.Relations = []Relation{
				{Kind: RelationRelated, Target: "other-task"},
				{Kind: RelationRelated, Target: "other-task"},
			}
		}, "is repeated"},
		{"too many relations", func(tmpl *Template) { tmpl.Relations = manyRelations }, "relations has"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tmpl := valid
			tc.mutate(&tmpl)
			issues := ValidateTemplate(tmpl)
			if len(issues) == 0 {
				t.Fatalf("ValidateTemplate accepted invalid template")
			}
			joined := strings.Join(issues, "; ")
			if !strings.Contains(joined, tc.want) {
				t.Fatalf("issues = %q, want substring %q", joined, tc.want)
			}
			if err := Validate(tmpl); err == nil {
				t.Fatal("Validate accepted invalid template")
			}
		})
	}
}

func minimalTemplate(id string) Template {
	return Template{
		ID:          id,
		Title:       "Task " + id,
		Category:    "web",
		Summary:     "Summary for " + id,
		Instruction: "Follow the authorized procedure for " + id + ".",
	}
}

func TestValidateSetChecksReferencesAndCycles(t *testing.T) {
	if issues := ValidateSet(nil); len(issues) == 0 {
		t.Fatal("empty set must be invalid")
	}
	if issues := ValidateSet([]Template{minimalTemplate("a-task"), minimalTemplate("a-task")}); len(issues) == 0 {
		t.Fatal("duplicate id must be invalid")
	}
	orphan := minimalTemplate("orphan-task")
	orphan.Relations = []Relation{{Kind: RelationRelated, Target: "missing-task"}}
	if issues := ValidateSet([]Template{orphan}); len(issues) == 0 || !strings.Contains(strings.Join(issues, ";"), "unknown template") {
		t.Fatalf("orphan relation issues = %v", issues)
	}

	// follow_up creates ordering edges a -> b -> a.
	a := minimalTemplate("a-task")
	b := minimalTemplate("b-task")
	a.Relations = []Relation{{Kind: RelationFollowUp, Target: "b-task"}}
	b.Relations = []Relation{{Kind: RelationFollowUp, Target: "a-task"}}
	issues := ValidateSet([]Template{a, b})
	if len(issues) == 0 || !strings.Contains(strings.Join(issues, ";"), "cycle") {
		t.Fatalf("follow_up cycle issues = %v", issues)
	}

	// prerequisite creates target -> source; follow_up creates source -> target.
	// Together on the same pair they form a two-node cycle.
	a = minimalTemplate("a-task")
	b = minimalTemplate("b-task")
	a.Relations = []Relation{
		{Kind: RelationPrerequisite, Target: "b-task"},
		{Kind: RelationFollowUp, Target: "b-task"},
	}
	if issues := ValidateSet([]Template{a, b}); len(issues) == 0 || !strings.Contains(strings.Join(issues, ";"), "cycle") {
		t.Fatalf("mixed cycle issues = %v", issues)
	}

	// Consistent ordering is accepted: b requires a before it and a suggests b next.
	a = minimalTemplate("a-task")
	b = minimalTemplate("b-task")
	a.Relations = []Relation{{Kind: RelationFollowUp, Target: "b-task"}}
	b.Relations = []Relation{{Kind: RelationPrerequisite, Target: "a-task"}}
	if issues := ValidateSet([]Template{a, b}); len(issues) > 0 {
		t.Fatalf("consistent ordering rejected: %v", issues)
	}

	// related edges are not ordering constraints and may cross-reference.
	a = minimalTemplate("a-task")
	b = minimalTemplate("b-task")
	a.Relations = []Relation{{Kind: RelationRelated, Target: "b-task"}}
	b.Relations = []Relation{{Kind: RelationRelated, Target: "a-task"}}
	if issues := ValidateSet([]Template{a, b}); len(issues) > 0 {
		t.Fatalf("related cross-reference rejected: %v", issues)
	}

	// A DAG is accepted: prerequisite before task, then follow-up.
	a = minimalTemplate("a-task")
	b = minimalTemplate("b-task")
	c := minimalTemplate("c-task")
	a.Relations = []Relation{{Kind: RelationFollowUp, Target: "b-task"}}
	b.Relations = []Relation{{Kind: RelationFollowUp, Target: "c-task"}}
	if issues := ValidateSet([]Template{a, b, c}); len(issues) > 0 {
		t.Fatalf("acyclic chain rejected: %v", issues)
	}
}

func TestValidateWithBuiltinsAndCatalogCollision(t *testing.T) {
	extra := minimalTemplate("custom-task")
	extra.Relations = []Relation{{Kind: RelationPrerequisite, Target: "recon-surface"}}
	if issues := ValidateWithBuiltins([]Template{extra}); len(issues) > 0 {
		t.Fatalf("operator template relating to builtin rejected: %v", issues)
	}
	collision := minimalTemplate("recon-surface")
	if issues := ValidateWithBuiltins([]Template{collision}); len(issues) == 0 {
		t.Fatal("builtin id collision accepted")
	}
	if _, err := NewCatalog([]Template{collision}); err == nil {
		t.Fatal("NewCatalog accepted builtin collision")
	}
	// Extra orphan relation fails combined validation.
	orphan := minimalTemplate("orphan-task")
	orphan.Relations = []Relation{{Kind: RelationRelated, Target: "nope-task"}}
	if _, err := NewCatalog([]Template{orphan}); err == nil {
		t.Fatal("NewCatalog accepted orphan relation")
	}
	if _, err := NewCatalog([]Template{extra}); err != nil {
		t.Fatalf("NewCatalog rejected valid extra: %v", err)
	}

	// A catalog with too many templates is rejected.
	var many []Template
	for i := 0; i < MaxTemplates; i++ {
		many = append(many, minimalTemplate(fmt.Sprintf("extra-%d", i)))
	}
	if _, err := NewCatalog(many); err == nil {
		t.Fatal("NewCatalog accepted more than MaxTemplates total")
	}
}
