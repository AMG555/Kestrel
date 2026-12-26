package tasktemplate

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"kestrel/internal/atomicfile"
)

// CategorySummary pairs a closed-vocabulary category with the templates that
// currently belong to it.
type CategorySummary struct {
	Category    Category `json:"category"`
	Count       int      `json:"count"`
	TemplateIDs []string `json:"template_ids"`
}

// Catalog is a validated, read-only view of built-in task templates plus any
// operator templates loaded from a directory. Every template in a catalog is
// reachable by id and has all of its relation targets present in the catalog.
type Catalog struct {
	order       []Template
	byID        map[string]Template
	operatorIDs map[string]bool
}

var (
	builtinCatalogOnce sync.Once
	builtinCatalogInst *Catalog
	builtinCatalogErr  error
)

// BuiltinCatalog returns the catalog of shipped templates.
func BuiltinCatalog() *Catalog {
	builtinCatalogOnce.Do(func() {
		builtinCatalogInst, builtinCatalogErr = NewCatalog(nil)
	})
	if builtinCatalogErr != nil {
		panic("tasktemplate: built-in catalog is invalid: " + builtinCatalogErr.Error())
	}
	return builtinCatalogInst
}

// NewCatalog validates extra templates together with the shipped catalog and
// returns the combined catalog. Extra templates may relate to built-in
// templates, but they may not collide with a built-in id, orphan a relation or
// introduce a cycle.
func NewCatalog(extra []Template) (*Catalog, error) {
	if len(builtinTemplates)+len(extra) > MaxTemplates {
		return nil, fmt.Errorf("task template catalog has %d entries, maximum is %d", len(builtinTemplates)+len(extra), MaxTemplates)
	}
	combined := make([]Template, 0, len(builtinTemplates)+len(extra))
	combined = append(combined, Builtins()...)
	for i := range extra {
		combined = append(combined, cloneTemplate(extra[i]))
	}
	if issues := ValidateSet(combined); len(issues) > 0 {
		return nil, fmt.Errorf("invalid task template catalog: %s", strings.Join(issues, "; "))
	}
	c := &Catalog{
		order:       make([]Template, 0, len(combined)),
		byID:        make(map[string]Template, len(combined)),
		operatorIDs: make(map[string]bool, len(extra)),
	}
	c.order = append(c.order, combined...)
	sort.Slice(c.order, func(i, j int) bool { return c.order[i].ID < c.order[j].ID })
	for _, t := range c.order {
		c.byID[t.ID] = t
	}
	for _, t := range extra {
		if t.ID != "" {
			c.operatorIDs[t.ID] = true
		}
	}
	return c, nil
}

// LoadCatalog builds a catalog from the built-ins and, when dir is non-empty,
// the operator JSON templates in that directory. The directory must exist and
// contain only regular *.json files named after their template id; any
// unreadable, malformed or conflicting file fails the whole load closed.
func LoadCatalog(dir string) (*Catalog, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return BuiltinCatalog(), nil
	}
	extra, exists, err := readOperatorDirIfExists(dir)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, fmt.Errorf("task template directory %q does not exist", dir)
	}
	return NewCatalog(extra)
}

func readOperatorDirIfExists(dir string) ([]Template, bool, error) {
	info, err := os.Lstat(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("inspect task template directory: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, false, fmt.Errorf("task template directory %q must not be a symlink", dir)
	}
	if !info.IsDir() {
		return nil, false, fmt.Errorf("task template path %q is not a directory", dir)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, false, fmt.Errorf("read task template directory: %w", err)
	}
	if len(entries)+len(builtinTemplates) > MaxTemplates {
		return nil, false, fmt.Errorf("task template directory has %d files, which would exceed the %d template catalog limit", len(entries), MaxTemplates)
	}
	extra := make([]Template, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if entry.Type()&os.ModeSymlink != 0 {
			return nil, false, fmt.Errorf("task template directory entry %q must not be a symlink", name)
		}
		if entry.IsDir() {
			return nil, false, fmt.Errorf("task template directory must not contain subdirectory %q", name)
		}
		if !entry.Type().IsRegular() {
			return nil, false, fmt.Errorf("task template directory entry %q is not a regular file", name)
		}
		if !strings.HasSuffix(name, ".json") || strings.HasPrefix(name, ".") {
			return nil, false, fmt.Errorf("task template directory entry %q must be a regular .json file named after its template id", name)
		}
		filePath := filepath.Join(dir, name)
		fileInfo, err := os.Lstat(filePath)
		if err != nil {
			return nil, false, fmt.Errorf("inspect task template file %q: %w", name, err)
		}
		if fileInfo.Mode()&os.ModeSymlink != 0 || !fileInfo.Mode().IsRegular() {
			return nil, false, fmt.Errorf("task template file %q must be a regular file", name)
		}
		if fileInfo.Size() > MaxTemplateFileSize {
			return nil, false, fmt.Errorf("task template file %q exceeds the %d byte limit", name, MaxTemplateFileSize)
		}
		raw, err := os.ReadFile(filePath)
		if err != nil {
			return nil, false, fmt.Errorf("read task template file %q: %w", name, err)
		}
		tmpl, err := parseTemplateJSON(raw)
		if err != nil {
			return nil, false, fmt.Errorf("task template file %q is invalid: %w", name, err)
		}
		if name != tmpl.ID+".json" {
			return nil, false, fmt.Errorf("task template file %q must be named %q", name, tmpl.ID+".json")
		}
		extra = append(extra, tmpl)
	}
	return extra, true, nil
}

// Templates returns copies of every template in the catalog, ordered by id.
func (c *Catalog) Templates() []Template {
	if c == nil {
		return nil
	}
	out := make([]Template, len(c.order))
	for i := range c.order {
		out[i] = cloneTemplate(c.order[i])
	}
	return out
}

// List returns templates in the given category, or every template when
// category is empty. An unknown category is an error listing the closed set.
func (c *Catalog) List(category string) ([]Template, error) {
	if c == nil {
		return nil, nil
	}
	category = strings.TrimSpace(category)
	if category != "" {
		if _, ok := LookupCategory(category); !ok {
			return nil, fmt.Errorf("unknown task template category %q (want: %s)", category, strings.Join(CategoryIDs(), ", "))
		}
	}
	out := make([]Template, 0, len(c.order))
	for _, t := range c.order {
		if category == "" || t.Category == category {
			out = append(out, cloneTemplate(t))
		}
	}
	return out, nil
}

// Get returns the template with the given id.
func (c *Catalog) Get(id string) (Template, bool) {
	if c == nil {
		return Template{}, false
	}
	t, ok := c.byID[strings.TrimSpace(id)]
	if !ok {
		return Template{}, false
	}
	return cloneTemplate(t), true
}

// IsOperator reports whether id was loaded from an operator directory rather
// than shipped with the binary.
func (c *Catalog) IsOperator(id string) bool {
	if c == nil {
		return false
	}
	return c.operatorIDs[strings.TrimSpace(id)]
}

// CategorySummaries returns every closed-vocabulary category with its current
// template ids, including categories that are currently empty.
func (c *Catalog) CategorySummaries() []CategorySummary {
	out := make([]CategorySummary, 0, len(categories))
	for _, cat := range categories {
		summary := CategorySummary{Category: cat, TemplateIDs: []string{}}
		if c != nil {
			for _, t := range c.order {
				if t.Category == cat.ID {
					summary.TemplateIDs = append(summary.TemplateIDs, t.ID)
				}
			}
		}
		summary.Count = len(summary.TemplateIDs)
		out = append(out, summary)
	}
	return out
}

// ImportResult reports exactly what an archive import did. Directories are
// changed only after the whole archive and the resulting combined catalog have
// validated.
type ImportResult struct {
	Dir         string   `json:"dir"`
	ArchiveHash string   `json:"archive_hash"`
	ArchiveID   string   `json:"archive_id"`
	Imported    []string `json:"imported"`
	Replaced    []string `json:"replaced"`
	Unchanged   []string `json:"unchanged"`
	Total       int      `json:"total"`
}

// ImportArchiveToDir verifies archive and writes its templates into dir as
// individual <id>.json files. Existing files are left alone when the archived
// template is identical; a divergent existing template is refused unless
// overwrite is true. A template id that collides with a built-in is always
// refused, and the combined directory catalog must remain valid before any
// file is touched.
func ImportArchiveToDir(archive []byte, dir string, overwrite bool) (ImportResult, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return ImportResult{}, archiveError(ArchiveCodeRequired, "task template directory is required")
	}
	inspected, err := InspectArchive(archive)
	if err != nil {
		return ImportResult{}, err
	}
	for _, tmpl := range inspected.Templates {
		if IsBuiltinID(tmpl.ID) {
			return ImportResult{}, archiveError(ArchiveCodeBuiltinCollision,
				fmt.Sprintf("archive template id %q collides with a built-in template", tmpl.ID))
		}
	}
	existing, _, err := readOperatorDirIfExists(dir)
	if err != nil {
		return ImportResult{}, err
	}
	existingByID := make(map[string]Template, len(existing))
	for _, tmpl := range existing {
		existingByID[tmpl.ID] = tmpl
	}

	result := ImportResult{
		Dir:         dir,
		ArchiveHash: inspected.ArchiveHash,
		ArchiveID:   inspected.ArchiveID,
		Imported:    []string{},
		Replaced:    []string{},
		Unchanged:   []string{},
	}
	type pendingWrite struct {
		tmpl Template
		raw  []byte
	}
	var writes []pendingWrite
	merged := make(map[string]Template, len(existingByID)+len(inspected.Templates))
	for id, tmpl := range existingByID {
		merged[id] = tmpl
	}
	for _, tmpl := range inspected.Templates {
		canonical, err := canonicalTemplateBytes(tmpl)
		if err != nil {
			return ImportResult{}, archiveError(ArchiveCodeInvalidTemplate, fmt.Sprintf("encode template %q failed", tmpl.ID))
		}
		if current, exists := existingByID[tmpl.ID]; exists {
			currentCanonical, err := canonicalTemplateBytes(current)
			if err != nil {
				return ImportResult{}, archiveError(ArchiveCodeInvalidTemplate, fmt.Sprintf("encode existing template %q failed", tmpl.ID))
			}
			if string(currentCanonical) == string(canonical) {
				result.Unchanged = append(result.Unchanged, tmpl.ID)
				continue
			}
			if !overwrite {
				return ImportResult{}, archiveError(ArchiveCodeConflict,
					fmt.Sprintf("template %q already exists with different content (pass overwrite to replace it)", tmpl.ID))
			}
			result.Replaced = append(result.Replaced, tmpl.ID)
		} else {
			result.Imported = append(result.Imported, tmpl.ID)
		}
		merged[tmpl.ID] = tmpl
		writes = append(writes, pendingWrite{tmpl: tmpl, raw: canonical})
	}
	sort.Strings(result.Imported)
	sort.Strings(result.Replaced)
	sort.Strings(result.Unchanged)

	mergedList := make([]Template, 0, len(merged))
	for _, tmpl := range merged {
		mergedList = append(mergedList, tmpl)
	}
	sort.Slice(mergedList, func(i, j int) bool { return mergedList[i].ID < mergedList[j].ID })
	if _, err := NewCatalog(mergedList); err != nil {
		return ImportResult{}, archiveError(ArchiveCodeInvalidCatalog, err.Error())
	}

	if len(writes) > 0 {
		if err := ensureDirectory(dir); err != nil {
			return ImportResult{}, archiveError(ArchiveCodeIO, "create task template directory failed")
		}
		sort.Slice(writes, func(i, j int) bool { return writes[i].tmpl.ID < writes[j].tmpl.ID })
		for _, write := range writes {
			data := append(append([]byte(nil), write.raw...), '\n')
			target := filepath.Join(dir, write.tmpl.ID+".json")
			if err := atomicfile.WriteFile(target, data, 0o644); err != nil {
				return ImportResult{}, archiveError(ArchiveCodeIO, fmt.Sprintf("write template %q failed", write.tmpl.ID))
			}
		}
	}
	result.Total = len(merged)
	return result, nil
}

func ensureDirectory(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return os.MkdirAll(dir, 0o755)
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("task template directory must not be a symlink")
	}
	if !info.IsDir() {
		return fmt.Errorf("task template path is not a directory")
	}
	return nil
}
