package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"kestrel/internal/atomicfile"
	"kestrel/internal/clierr"
	"kestrel/internal/tasktemplate"
)

// taskTemplateCommandOptions carries a parsed `kestrel task-template`
// invocation. The command works offline against the templates embedded in the
// binary, optionally combined with an operator directory passed explicitly.
type taskTemplateCommandOptions struct {
	Action    string
	Args      []string
	Dir       string
	Out       string
	Overwrite bool
	JSON      bool
}

func runTaskTemplateCommand(w io.Writer, opts taskTemplateCommandOptions) error {
	action := strings.ToLower(strings.TrimSpace(opts.Action))
	if action == "" {
		action = "list"
	}
	switch action {
	case "list", "ls":
		return runTaskTemplateList(w, opts)
	case "show", "get":
		return runTaskTemplateShow(w, opts)
	case "categories", "category":
		return runTaskTemplateCategories(w, opts)
	case "export":
		return runTaskTemplateExport(w, opts)
	case "inspect":
		return runTaskTemplateInspect(w, opts)
	case "import":
		return runTaskTemplateImport(w, opts)
	default:
		return clierr.New(clierr.CodeUsage, fmt.Sprintf("unknown task-template action %q (want: list, show, categories, export, inspect, import)", opts.Action))
	}
}

func loadTaskTemplateCatalog(dir string) (*tasktemplate.Catalog, error) {
	if strings.TrimSpace(dir) == "" {
		return tasktemplate.BuiltinCatalog(), nil
	}
	catalog, err := tasktemplate.LoadCatalog(dir)
	if err != nil {
		return nil, clierr.Wrap(clierr.CodeConfig, err)
	}
	return catalog, nil
}

func writeTaskTemplateJSON(w io.Writer, value any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(value)
}

func taskTemplateRow(tmpl tasktemplate.Template, catalog *tasktemplate.Catalog) map[string]any {
	return map[string]any{
		"id":       tmpl.ID,
		"title":    tmpl.Title,
		"category": tmpl.Category,
		"summary":  tmpl.Summary,
		"tags":     tmpl.Tags,
		"operator": catalog.IsOperator(tmpl.ID),
	}
}

func runTaskTemplateList(w io.Writer, opts taskTemplateCommandOptions) error {
	if len(opts.Args) > 1 {
		return clierr.New(clierr.CodeUsage, "task-template list accepts at most one category")
	}
	category := ""
	if len(opts.Args) == 1 {
		category = strings.TrimSpace(opts.Args[0])
	}
	catalog, err := loadTaskTemplateCatalog(opts.Dir)
	if err != nil {
		return err
	}
	templates, err := catalog.List(category)
	if err != nil {
		return clierr.New(clierr.CodeUsage, err.Error())
	}
	if opts.JSON {
		rows := make([]map[string]any, 0, len(templates))
		for _, tmpl := range templates {
			rows = append(rows, taskTemplateRow(tmpl, catalog))
		}
		return writeTaskTemplateJSON(w, map[string]any{
			"count":     len(rows),
			"category":  category,
			"templates": rows,
		})
	}
	if category != "" {
		fmt.Fprintf(w, "%d task template(s) in category %s:\n", len(templates), category)
	} else {
		fmt.Fprintf(w, "%d task template(s):\n", len(templates))
	}
	for _, tmpl := range templates {
		origin := ""
		if catalog.IsOperator(tmpl.ID) {
			origin = " (operator)"
		}
		fmt.Fprintf(w, "  %-28s %-10s %s%s\n", tmpl.ID, tmpl.Category, tmpl.Title, origin)
	}
	fmt.Fprintln(w, "\nShow one with `kestrel task-template show <id>`; browse categories with `kestrel task-template categories`.")
	return nil
}

func runTaskTemplateShow(w io.Writer, opts taskTemplateCommandOptions) error {
	if len(opts.Args) != 1 || strings.TrimSpace(opts.Args[0]) == "" {
		return clierr.New(clierr.CodeUsage, "task-template show requires an id (see `kestrel task-template list`)")
	}
	catalog, err := loadTaskTemplateCatalog(opts.Dir)
	if err != nil {
		return err
	}
	id := strings.TrimSpace(opts.Args[0])
	tmpl, ok := catalog.Get(id)
	if !ok {
		ids := make([]string, 0, len(catalog.Templates()))
		for _, item := range catalog.Templates() {
			ids = append(ids, item.ID)
		}
		return clierr.New(clierr.CodeNotFound, fmt.Sprintf("no such task template %q (available: %s)", id, strings.Join(ids, ", ")))
	}
	category, _ := tasktemplate.LookupCategory(tmpl.Category)
	relations := make([]map[string]any, 0, len(tmpl.Relations))
	for _, rel := range tmpl.Relations {
		row := map[string]any{"kind": rel.Kind, "target": rel.Target}
		if target, ok := catalog.Get(rel.Target); ok {
			row["title"] = target.Title
			row["category"] = target.Category
			row["operator"] = catalog.IsOperator(target.ID)
		}
		relations = append(relations, row)
	}
	if opts.JSON {
		return writeTaskTemplateJSON(w, map[string]any{
			"template":  tmpl,
			"category":  category,
			"operator":  catalog.IsOperator(tmpl.ID),
			"relations": relations,
		})
	}
	fmt.Fprintf(w, "Task template: %s — %s\n", tmpl.ID, tmpl.Title)
	fmt.Fprintf(w, "Category: %s (%s)\n", tmpl.Category, category.Title)
	if catalog.IsOperator(tmpl.ID) {
		fmt.Fprintln(w, "Origin: operator directory")
	} else {
		fmt.Fprintln(w, "Origin: built-in")
	}
	if len(tmpl.Tags) > 0 {
		fmt.Fprintf(w, "Tags: %s\n", strings.Join(tmpl.Tags, ", "))
	}
	fmt.Fprintf(w, "Summary: %s\n", tmpl.Summary)
	fmt.Fprintf(w, "\nInstruction:\n%s\n", tmpl.Instruction)
	if len(tmpl.RecommendedTools) > 0 {
		fmt.Fprintf(w, "\nRecommended tools: %s\n", strings.Join(tmpl.RecommendedTools, ", "))
	}
	if len(tmpl.RecommendedWordlists) > 0 {
		fmt.Fprintf(w, "Recommended wordlists: %s\n", strings.Join(tmpl.RecommendedWordlists, ", "))
	}
	if tmpl.Playbook != "" {
		fmt.Fprintf(w, "Playbook: %s\n", tmpl.Playbook)
	}
	if tmpl.ScanMode != "" {
		fmt.Fprintf(w, "Scan mode: %s\n", tmpl.ScanMode)
	}
	if len(tmpl.Relations) > 0 {
		fmt.Fprintln(w, "Relations:")
		for _, rel := range tmpl.Relations {
			targetLabel := rel.Target
			if target, ok := catalog.Get(rel.Target); ok {
				targetLabel = fmt.Sprintf("%s — %s", rel.Target, target.Title)
			}
			fmt.Fprintf(w, "  %-12s -> %s\n", rel.Kind, targetLabel)
		}
	}
	return nil
}

func runTaskTemplateCategories(w io.Writer, opts taskTemplateCommandOptions) error {
	if len(opts.Args) > 0 {
		return clierr.New(clierr.CodeUsage, "task-template categories takes no arguments")
	}
	catalog, err := loadTaskTemplateCatalog(opts.Dir)
	if err != nil {
		return err
	}
	summaries := catalog.CategorySummaries()
	if opts.JSON {
		return writeTaskTemplateJSON(w, map[string]any{
			"count":      len(summaries),
			"categories": summaries,
		})
	}
	fmt.Fprintf(w, "%d task template categories:\n", len(summaries))
	for _, summary := range summaries {
		fmt.Fprintf(w, "  %-10s %-26s %2d  %s\n", summary.Category.ID, summary.Category.Title, summary.Count, summary.Category.Summary)
	}
	return nil
}

func runTaskTemplateExport(w io.Writer, opts taskTemplateCommandOptions) error {
	outPath := strings.TrimSpace(opts.Out)
	if outPath == "" {
		return clierr.New(clierr.CodeUsage, "task-template export requires -task-template-out <file>")
	}
	catalog, err := loadTaskTemplateCatalog(opts.Dir)
	if err != nil {
		return err
	}
	var selected []tasktemplate.Template
	if len(opts.Args) == 0 {
		selected = catalog.Templates()
	} else {
		seen := map[string]bool{}
		for _, raw := range opts.Args {
			id := strings.TrimSpace(raw)
			if id == "" {
				return clierr.New(clierr.CodeUsage, "task-template export ids must not be empty")
			}
			if seen[id] {
				return clierr.New(clierr.CodeUsage, fmt.Sprintf("task-template export repeats id %q", id))
			}
			seen[id] = true
			tmpl, ok := catalog.Get(id)
			if !ok {
				return clierr.New(clierr.CodeNotFound, fmt.Sprintf("no such task template %q", id))
			}
			selected = append(selected, tmpl)
		}
	}
	archive, meta, err := tasktemplate.ExportArchive(selected)
	if err != nil {
		return clierr.Wrap(clierr.CodeExportFailed, err)
	}
	if err := atomicfile.WriteFile(outPath, archive, 0o644); err != nil {
		return clierr.Wrap(clierr.CodeExportFailed, fmt.Errorf("write task template archive: %w", err))
	}
	if opts.JSON {
		return writeTaskTemplateJSON(w, map[string]any{
			"path":         outPath,
			"archive_hash": meta.ArchiveHash,
			"archive_id":   meta.ArchiveID,
			"file_name":    meta.FileName,
			"count":        meta.Count,
			"template_ids": meta.TemplateIDs,
		})
	}
	fmt.Fprintf(w, "Wrote %d task template(s) to %s\n", meta.Count, outPath)
	fmt.Fprintf(w, "Archive id: %s\nArchive hash: %s\n", meta.ArchiveID, meta.ArchiveHash)
	return nil
}

func readTaskTemplateArchiveFile(path string) ([]byte, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, fmt.Errorf("task template archive path is required")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("read task template archive: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing to read task template archive %q: path is a symlink", path)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("task template archive %q is not a regular file", path)
	}
	if info.Size() > tasktemplate.MaxArchiveBytes {
		return nil, fmt.Errorf("task template archive exceeds size limit")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("read task template archive: %w", err)
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, tasktemplate.MaxArchiveBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read task template archive: %w", err)
	}
	if len(raw) > tasktemplate.MaxArchiveBytes {
		return nil, fmt.Errorf("task template archive exceeds size limit")
	}
	return raw, nil
}

func runTaskTemplateInspect(w io.Writer, opts taskTemplateCommandOptions) error {
	if len(opts.Args) != 1 || strings.TrimSpace(opts.Args[0]) == "" {
		return clierr.New(clierr.CodeUsage, "task-template inspect requires an archive file")
	}
	archive, err := readTaskTemplateArchiveFile(opts.Args[0])
	if err != nil {
		return clierr.Wrap(clierr.CodeImportFailed, err)
	}
	inspected, err := tasktemplate.InspectArchive(archive)
	if err != nil {
		return clierr.Wrap(clierr.CodeImportFailed, err)
	}
	if opts.JSON {
		rows := make([]map[string]any, 0, len(inspected.Templates))
		for _, tmpl := range inspected.Templates {
			rows = append(rows, map[string]any{
				"id":       tmpl.ID,
				"title":    tmpl.Title,
				"category": tmpl.Category,
				"summary":  tmpl.Summary,
				"tags":     tmpl.Tags,
			})
		}
		return writeTaskTemplateJSON(w, map[string]any{
			"archive_hash":   inspected.ArchiveHash,
			"archive_id":     inspected.ArchiveID,
			"archive_format": inspected.Manifest.ArchiveFormat,
			"format_version": inspected.Manifest.FormatVersion,
			"created_at":     inspected.Manifest.CreatedAt,
			"count":          len(inspected.Templates),
			"templates":      rows,
		})
	}
	fmt.Fprintf(w, "Task template archive: %s\n", inspected.ArchiveID)
	fmt.Fprintf(w, "Archive hash: %s\n", inspected.ArchiveHash)
	fmt.Fprintf(w, "Format: %s %s (created %s)\n", inspected.Manifest.ArchiveFormat, inspected.Manifest.FormatVersion, inspected.Manifest.CreatedAt)
	fmt.Fprintf(w, "%d template(s):\n", len(inspected.Templates))
	for _, tmpl := range inspected.Templates {
		fmt.Fprintf(w, "  %-28s %-10s %s\n", tmpl.ID, tmpl.Category, tmpl.Title)
	}
	return nil
}

func runTaskTemplateImport(w io.Writer, opts taskTemplateCommandOptions) error {
	if len(opts.Args) != 1 || strings.TrimSpace(opts.Args[0]) == "" {
		return clierr.New(clierr.CodeUsage, "task-template import requires an archive file")
	}
	dir := strings.TrimSpace(opts.Dir)
	if dir == "" {
		return clierr.New(clierr.CodeUsage, "task-template import requires -task-template-dir <dir>")
	}
	archive, err := readTaskTemplateArchiveFile(opts.Args[0])
	if err != nil {
		return clierr.Wrap(clierr.CodeImportFailed, err)
	}
	result, err := tasktemplate.ImportArchiveToDir(archive, dir, opts.Overwrite)
	if err != nil {
		return clierr.Wrap(clierr.CodeImportFailed, err)
	}
	if opts.JSON {
		return writeTaskTemplateJSON(w, result)
	}
	fmt.Fprintf(w, "Imported task template archive %s into %s\n", result.ArchiveID, result.Dir)
	fmt.Fprintf(w, "  new: %d  replaced: %d  unchanged: %d  total operator templates: %d\n",
		len(result.Imported), len(result.Replaced), len(result.Unchanged), result.Total)
	for _, id := range result.Imported {
		fmt.Fprintf(w, "  + %s\n", id)
	}
	for _, id := range result.Replaced {
		fmt.Fprintf(w, "  ~ %s\n", id)
	}
	for _, id := range result.Unchanged {
		fmt.Fprintf(w, "  = %s\n", id)
	}
	return nil
}
