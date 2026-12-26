package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kestrel/internal/clierr"
	"kestrel/internal/tasktemplate"
)

func testTaskTemplateExtras() []tasktemplate.Template {
	first := tasktemplate.Template{
		ID:          "custom-recon",
		Title:       "Custom Recon",
		Category:    "recon",
		Summary:     "A custom operator recon template.",
		Instruction: "Stay inside the authorized scope.",
		Relations:   []tasktemplate.Relation{{Kind: tasktemplate.RelationFollowUp, Target: "custom-review"}},
	}
	second := tasktemplate.Template{
		ID:          "custom-review",
		Title:       "Custom Review",
		Category:    "web",
		Summary:     "A custom operator review template.",
		Instruction: "Review the captured evidence.",
		Relations:   []tasktemplate.Relation{{Kind: tasktemplate.RelationPrerequisite, Target: "custom-recon"}},
	}
	return []tasktemplate.Template{first, second}
}

func writeTaskTemplateTestFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestRunTaskTemplateListShowCategories(t *testing.T) {
	var out bytes.Buffer
	if err := runTaskTemplateCommand(&out, taskTemplateCommandOptions{Action: "list"}); err != nil {
		t.Fatalf("list: %v", err)
	}
	if !strings.Contains(out.String(), "recon-surface") || !strings.Contains(out.String(), "web-app-baseline") {
		t.Fatalf("list output missing builtins: %s", out.String())
	}

	out.Reset()
	if err := runTaskTemplateCommand(&out, taskTemplateCommandOptions{Action: "list", JSON: true}); err != nil {
		t.Fatalf("list json: %v", err)
	}
	var listed struct {
		Count     int `json:"count"`
		Templates []struct {
			ID       string `json:"id"`
			Category string `json:"category"`
			Operator bool   `json:"operator"`
		} `json:"templates"`
	}
	if err := json.Unmarshal(out.Bytes(), &listed); err != nil {
		t.Fatalf("decode list json: %v\n%s", err, out.String())
	}
	if listed.Count == 0 || len(listed.Templates) != listed.Count {
		t.Fatalf("listed = %+v", listed)
	}
	for _, row := range listed.Templates {
		if row.Operator {
			t.Fatalf("builtin reported as operator: %+v", row)
		}
	}

	out.Reset()
	if err := runTaskTemplateCommand(&out, taskTemplateCommandOptions{Action: "list", Args: []string{"web"}}); err != nil {
		t.Fatalf("list category: %v", err)
	}
	if !strings.Contains(out.String(), "web-app-baseline") || strings.Contains(out.String(), "recon-surface ") {
		t.Fatalf("category list = %s", out.String())
	}
	out.Reset()
	if err := runTaskTemplateCommand(&out, taskTemplateCommandOptions{Action: "list", Args: []string{"nope"}}); clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("unknown category error = %v", err)
	}
	if err := runTaskTemplateCommand(&out, taskTemplateCommandOptions{Action: "list", Args: []string{"web", "extra"}}); clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("too many list args error = %v", err)
	}

	out.Reset()
	if err := runTaskTemplateCommand(&out, taskTemplateCommandOptions{Action: "show", Args: []string{"recon-surface"}}); err != nil {
		t.Fatalf("show: %v", err)
	}
	showText := out.String()
	for _, want := range []string{"recon-surface", "Reconnaissance Surface Map", "Recommended tools:", "Relations:", "built-in"} {
		if !strings.Contains(showText, want) {
			t.Fatalf("show text missing %q:\n%s", want, showText)
		}
	}
	out.Reset()
	if err := runTaskTemplateCommand(&out, taskTemplateCommandOptions{Action: "show", Args: []string{"recon-surface"}, JSON: true}); err != nil {
		t.Fatalf("show json: %v", err)
	}
	var shown struct {
		Template  tasktemplate.Template `json:"template"`
		Category  tasktemplate.Category `json:"category"`
		Operator  bool                  `json:"operator"`
		Relations []struct {
			Kind   string `json:"kind"`
			Target string `json:"target"`
			Title  string `json:"title"`
		} `json:"relations"`
	}
	if err := json.Unmarshal(out.Bytes(), &shown); err != nil {
		t.Fatalf("decode show json: %v", err)
	}
	if shown.Template.ID != "recon-surface" || shown.Category.ID != "recon" || shown.Operator || len(shown.Relations) == 0 || shown.Relations[0].Title == "" {
		t.Fatalf("shown = %+v", shown)
	}
	if err := runTaskTemplateCommand(&out, taskTemplateCommandOptions{Action: "show", Args: []string{"missing-task"}}); clierr.CodeOf(err) != clierr.CodeNotFound {
		t.Fatalf("unknown show error = %v", err)
	}
	if err := runTaskTemplateCommand(&out, taskTemplateCommandOptions{Action: "show"}); clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("missing show id error = %v", err)
	}

	out.Reset()
	if err := runTaskTemplateCommand(&out, taskTemplateCommandOptions{Action: "categories", JSON: true}); err != nil {
		t.Fatalf("categories json: %v", err)
	}
	var cats struct {
		Count      int                            `json:"count"`
		Categories []tasktemplate.CategorySummary `json:"categories"`
	}
	if err := json.Unmarshal(out.Bytes(), &cats); err != nil {
		t.Fatalf("decode categories: %v", err)
	}
	if cats.Count != 9 || len(cats.Categories) != 9 {
		t.Fatalf("categories = %+v", cats)
	}
	total := 0
	for _, cat := range cats.Categories {
		total += cat.Count
	}
	if total == 0 {
		t.Fatal("categories have no templates")
	}
	if err := runTaskTemplateCommand(&out, taskTemplateCommandOptions{Action: "categories", Args: []string{"extra"}}); clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("categories with args error = %v", err)
	}
}

func TestRunTaskTemplateWithOperatorDirectory(t *testing.T) {
	dir := t.TempDir()
	for _, tmpl := range testTaskTemplateExtras() {
		raw, err := json.Marshal(tmpl)
		if err != nil {
			t.Fatal(err)
		}
		writeTaskTemplateTestFile(t, filepath.Join(dir, tmpl.ID+".json"), raw)
	}

	var out bytes.Buffer
	if err := runTaskTemplateCommand(&out, taskTemplateCommandOptions{Action: "list", Dir: dir, JSON: true}); err != nil {
		t.Fatalf("list with operator dir: %v", err)
	}
	var listed struct {
		Count     int `json:"count"`
		Templates []struct {
			ID       string `json:"id"`
			Operator bool   `json:"operator"`
		} `json:"templates"`
	}
	if err := json.Unmarshal(out.Bytes(), &listed); err != nil {
		t.Fatalf("decode: %v", err)
	}
	operatorCount := 0
	for _, row := range listed.Templates {
		if row.Operator {
			operatorCount++
		}
	}
	if operatorCount != 2 || listed.Count != len(tasktemplate.BuiltinIDs())+2 {
		t.Fatalf("list with operator dir = %+v", listed)
	}

	out.Reset()
	if err := runTaskTemplateCommand(&out, taskTemplateCommandOptions{Action: "show", Args: []string{"custom-recon"}, Dir: dir}); err != nil {
		t.Fatalf("show custom: %v", err)
	}
	if !strings.Contains(out.String(), "operator directory") || !strings.Contains(out.String(), "custom-review") {
		t.Fatalf("show custom = %s", out.String())
	}

	badDir := t.TempDir()
	writeTaskTemplateTestFile(t, filepath.Join(badDir, "bad-task.json"), []byte("{"))
	out.Reset()
	if err := runTaskTemplateCommand(&out, taskTemplateCommandOptions{Action: "list", Dir: badDir}); clierr.CodeOf(err) != clierr.CodeConfig {
		t.Fatalf("invalid operator dir error = %v", err)
	}
	if err := runTaskTemplateCommand(&out, taskTemplateCommandOptions{Action: "list", Dir: filepath.Join(t.TempDir(), "missing")}); clierr.CodeOf(err) != clierr.CodeConfig {
		t.Fatalf("missing operator dir error = %v", err)
	}
}

func TestRunTaskTemplateExportInspectImportLifecycle(t *testing.T) {
	work := t.TempDir()
	allArchive := filepath.Join(work, "all.zip")
	var out bytes.Buffer
	if err := runTaskTemplateCommand(&out, taskTemplateCommandOptions{
		Action: "export",
		Out:    allArchive,
		JSON:   true,
	}); err != nil {
		t.Fatalf("export all: %v", err)
	}
	var exported struct {
		Path       string   `json:"path"`
		ArchiveID  string   `json:"archive_id"`
		Count      int      `json:"count"`
		TemplateID []string `json:"template_ids"`
	}
	if err := json.Unmarshal(out.Bytes(), &exported); err != nil {
		t.Fatalf("decode export: %v", err)
	}
	if exported.Path != allArchive || exported.Count != len(tasktemplate.BuiltinIDs()) || len(exported.TemplateID) != exported.Count {
		t.Fatalf("exported = %+v", exported)
	}
	raw, err := os.ReadFile(allArchive)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tasktemplate.InspectArchive(raw); err != nil {
		t.Fatalf("exported archive did not inspect: %v", err)
	}

	// Export a closed subset (a single template with a relation would be
	// rejected with guidance from the validator).
	subsetArchive := filepath.Join(work, "subset.zip")
	out.Reset()
	if err := runTaskTemplateCommand(&out, taskTemplateCommandOptions{
		Action: "export",
		Args:   []string{"findings-triage", "regression-retest"},
		Out:    subsetArchive,
	}); err != nil {
		t.Fatalf("export subset: %v", err)
	}
	if !strings.Contains(out.String(), "Wrote 2 task template(s)") {
		t.Fatalf("export subset output = %s", out.String())
	}
	if err := runTaskTemplateCommand(&out, taskTemplateCommandOptions{
		Action: "export", Args: []string{"findings-triage"}, Out: filepath.Join(work, "bad.zip"),
	}); clierr.CodeOf(err) != clierr.CodeExportFailed {
		t.Fatalf("orphan subset export error = %v", err)
	}
	if err := runTaskTemplateCommand(&out, taskTemplateCommandOptions{Action: "export", Out: filepath.Join(work, "x.zip"), Args: []string{"missing-task"}}); clierr.CodeOf(err) != clierr.CodeNotFound {
		t.Fatalf("unknown export id error = %v", err)
	}
	if err := runTaskTemplateCommand(&out, taskTemplateCommandOptions{Action: "export", Out: filepath.Join(work, "x.zip"), Args: []string{"findings-triage", "findings-triage"}}); clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("duplicate export id error = %v", err)
	}
	if err := runTaskTemplateCommand(&out, taskTemplateCommandOptions{Action: "export"}); clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("missing out error = %v", err)
	}

	// Inspect reports the archive without writing anything.
	out.Reset()
	if err := runTaskTemplateCommand(&out, taskTemplateCommandOptions{Action: "inspect", Args: []string{subsetArchive}, JSON: true}); err != nil {
		t.Fatalf("inspect: %v", err)
	}
	var inspected struct {
		Count     int `json:"count"`
		Templates []struct {
			ID string `json:"id"`
		} `json:"templates"`
	}
	if err := json.Unmarshal(out.Bytes(), &inspected); err != nil {
		t.Fatalf("decode inspect: %v", err)
	}
	if inspected.Count != 2 || len(inspected.Templates) != 2 {
		t.Fatalf("inspected = %+v", inspected)
	}
	if err := runTaskTemplateCommand(&out, taskTemplateCommandOptions{Action: "inspect"}); clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("missing inspect arg error = %v", err)
	}
	if err := runTaskTemplateCommand(&out, taskTemplateCommandOptions{Action: "inspect", Args: []string{filepath.Join(work, "missing.zip")}}); clierr.CodeOf(err) != clierr.CodeImportFailed {
		t.Fatalf("missing inspect file error = %v", err)
	}
	badArchive := filepath.Join(work, "bad.zip")
	writeTaskTemplateTestFile(t, badArchive, []byte("not a zip"))
	if err := runTaskTemplateCommand(&out, taskTemplateCommandOptions{Action: "inspect", Args: []string{badArchive}}); clierr.CodeOf(err) != clierr.CodeImportFailed {
		t.Fatalf("bad archive inspect error = %v", err)
	}

	// Import operator templates into a fresh directory, then re-import and
	// overwrite a changed archive.
	extraArchive, _, err := tasktemplate.ExportArchive(testTaskTemplateExtras())
	if err != nil {
		t.Fatal(err)
	}
	extraPath := filepath.Join(work, "extra.zip")
	writeTaskTemplateTestFile(t, extraPath, extraArchive)
	targetDir := filepath.Join(work, "operator")
	out.Reset()
	if err := runTaskTemplateCommand(&out, taskTemplateCommandOptions{Action: "import", Args: []string{extraPath}, Dir: targetDir, JSON: true}); err != nil {
		t.Fatalf("import: %v", err)
	}
	var imported tasktemplate.ImportResult
	if err := json.Unmarshal(out.Bytes(), &imported); err != nil {
		t.Fatalf("decode import: %v", err)
	}
	if strings.Join(imported.Imported, ",") != "custom-recon,custom-review" || imported.Total != 2 {
		t.Fatalf("imported = %+v", imported)
	}
	if _, err := os.Stat(filepath.Join(targetDir, "custom-recon.json")); err != nil {
		t.Fatalf("imported file missing: %v", err)
	}
	out.Reset()
	if err := runTaskTemplateCommand(&out, taskTemplateCommandOptions{Action: "import", Args: []string{extraPath}, Dir: targetDir}); err != nil {
		t.Fatalf("idempotent import: %v", err)
	}
	if !strings.Contains(out.String(), "unchanged: 2") {
		t.Fatalf("idempotent import output = %s", out.String())
	}

	changed := testTaskTemplateExtras()
	changed[0].Title = "Changed Custom Recon"
	changedArchive, _, err := tasktemplate.ExportArchive(changed)
	if err != nil {
		t.Fatal(err)
	}
	changedPath := filepath.Join(work, "changed.zip")
	writeTaskTemplateTestFile(t, changedPath, changedArchive)
	if err := runTaskTemplateCommand(&out, taskTemplateCommandOptions{Action: "import", Args: []string{changedPath}, Dir: targetDir}); clierr.CodeOf(err) != clierr.CodeImportFailed {
		t.Fatalf("conflict import error = %v", err)
	}
	if err := runTaskTemplateCommand(&out, taskTemplateCommandOptions{Action: "import", Args: []string{changedPath}, Dir: targetDir, Overwrite: true}); err != nil {
		t.Fatalf("overwrite import: %v", err)
	}

	if err := runTaskTemplateCommand(&out, taskTemplateCommandOptions{Action: "import"}); clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("missing import arg error = %v", err)
	}
	if err := runTaskTemplateCommand(&out, taskTemplateCommandOptions{Action: "import", Args: []string{extraPath}}); clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("missing import dir error = %v", err)
	}
	if err := runTaskTemplateCommand(&out, taskTemplateCommandOptions{Action: "import", Args: []string{badArchive}, Dir: targetDir}); clierr.CodeOf(err) != clierr.CodeImportFailed {
		t.Fatalf("bad import archive error = %v", err)
	}
	if err := runTaskTemplateCommand(&out, taskTemplateCommandOptions{Action: "frobnicate"}); clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("unknown action error = %v", err)
	}

	// Symlinked archive files are refused rather than followed.
	link := filepath.Join(work, "link.zip")
	if err := os.Symlink(extraPath, link); err == nil {
		if err := runTaskTemplateCommand(&out, taskTemplateCommandOptions{Action: "inspect", Args: []string{link}}); clierr.CodeOf(err) != clierr.CodeImportFailed {
			t.Fatalf("symlink inspect error = %v", err)
		}
	}
}
