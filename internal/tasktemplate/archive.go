package tasktemplate

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
)

// Archive format identifiers and hard bounds. Archives carry inert JSON
// templates only; these limits keep a hostile or corrupt archive from turning
// into an unbounded read or write.
const (
	ArchiveFormat        = "kestrelai.task-template-archive"
	ArchiveFormatVersion = "1.0"

	MaxArchiveBytes     = 2 << 20
	MaxExtractedBytes   = 4 << 20
	MaxArchiveEntries   = 2*MaxTemplates + 2
	MaxTemplateFileSize = 64 << 10
	MaxManifestBytes    = 256 << 10
	MaxChecksumsBytes   = 64 << 10
)

// Archive error codes form a closed vocabulary so CLI and HTTP callers can
// branch on a stable code instead of parsing prose.
const (
	ArchiveCodeRequired         = "TTPL_ARCHIVE_REQUIRED"
	ArchiveCodeTooLarge         = "TTPL_ARCHIVE_TOO_LARGE"
	ArchiveCodeInvalid          = "TTPL_ARCHIVE_INVALID"
	ArchiveCodeUnsupported      = "TTPL_ARCHIVE_UNSUPPORTED"
	ArchiveCodeChecksum         = "TTPL_ARCHIVE_CHECKSUM"
	ArchiveCodeInvalidTemplate  = "TTPL_ARCHIVE_INVALID_TEMPLATE"
	ArchiveCodeConflict         = "TTPL_ARCHIVE_CONFLICT"
	ArchiveCodeBuiltinCollision = "TTPL_ARCHIVE_BUILTIN_COLLISION"
	ArchiveCodeInvalidCatalog   = "TTPL_ARCHIVE_INVALID_CATALOG"
	ArchiveCodeIO               = "TTPL_ARCHIVE_IO"
)

// ArchiveError carries a stable code and a safe, client-facing message.
type ArchiveError struct {
	Code    string
	Message string
}

func (e *ArchiveError) Error() string { return e.Code + ": " + e.Message }

func archiveError(code, message string) error {
	return &ArchiveError{Code: code, Message: message}
}

// ArchiveErrorCode returns the contract code of err, or "" when err is not an
// *ArchiveError.
func ArchiveErrorCode(err error) string {
	var target *ArchiveError
	if errors.As(err, &target) {
		return target.Code
	}
	return ""
}

// ArchiveManifestItem names one template file inside an archive.
type ArchiveManifestItem struct {
	Path        string `json:"path"`
	TemplateID  string `json:"template_id"`
	ContentHash string `json:"content_hash"`
}

// ArchiveManifest is the machine-readable index stored at manifest.json.
type ArchiveManifest struct {
	ArchiveFormat string                `json:"archive_format"`
	FormatVersion string                `json:"format_version"`
	ArchiveID     string                `json:"archive_id"`
	CreatedAt     string                `json:"created_at"`
	Items         []ArchiveManifestItem `json:"items"`
}

// ArchiveMetadata describes a freshly exported archive.
type ArchiveMetadata struct {
	ArchiveHash string   `json:"archive_hash"`
	ArchiveID   string   `json:"archive_id"`
	FileName    string   `json:"file_name"`
	Count       int      `json:"count"`
	TemplateIDs []string `json:"template_ids"`
}

// InspectionResult is a fully verified archive; nothing has been written.
type InspectionResult struct {
	ArchiveHash string
	ArchiveID   string
	Manifest    ArchiveManifest
	Templates   []Template
}

var (
	archiveIDPattern = regexp.MustCompile(`^tta_[0-9a-f]{16}$`)
	hexHashPattern   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func sha256Prefixed(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func validPrefixedHash(value string) bool {
	if !strings.HasPrefix(value, "sha256:") {
		return false
	}
	return hexHashPattern.MatchString(strings.TrimPrefix(value, "sha256:"))
}

func normalizeTemplate(t Template) Template {
	cp := cloneTemplate(t)
	cp.Tags = sortedUnique(cp.Tags)
	cp.RecommendedTools = sortedUnique(cp.RecommendedTools)
	cp.RecommendedWordlists = sortedUnique(cp.RecommendedWordlists)
	if len(cp.Relations) > 0 {
		sort.Slice(cp.Relations, func(i, j int) bool {
			if cp.Relations[i].Kind != cp.Relations[j].Kind {
				return cp.Relations[i].Kind < cp.Relations[j].Kind
			}
			return cp.Relations[i].Target < cp.Relations[j].Target
		})
	}
	if len(cp.Tags) == 0 {
		cp.Tags = nil
	}
	if len(cp.RecommendedTools) == 0 {
		cp.RecommendedTools = nil
	}
	if len(cp.RecommendedWordlists) == 0 {
		cp.RecommendedWordlists = nil
	}
	if len(cp.Relations) == 0 {
		cp.Relations = nil
	}
	return cp
}

func sortedUnique(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	cp := append([]string(nil), in...)
	sort.Strings(cp)
	out := cp[:1]
	for _, v := range cp[1:] {
		if v != out[len(out)-1] {
			out = append(out, v)
		}
	}
	return out
}

func canonicalTemplateBytes(t Template) ([]byte, error) {
	return json.Marshal(normalizeTemplate(t))
}

func templatePath(id string) string { return path.Join("templates", id+".json") }

// ExportArchive builds a deterministic, self-describing ZIP archive of the
// given templates. The set must be internally valid: unique ids, relation
// targets that exist in the set, and an acyclic prerequisite/follow_up graph.
// Identical template sets always produce byte-identical archives.
func ExportArchive(templates []Template) ([]byte, ArchiveMetadata, error) {
	if len(templates) == 0 {
		return nil, ArchiveMetadata{}, archiveError(ArchiveCodeRequired, "at least one task template is required")
	}
	if len(templates) > MaxTemplates {
		return nil, ArchiveMetadata{}, archiveError(ArchiveCodeTooLarge, fmt.Sprintf("template set has more than %d entries", MaxTemplates))
	}
	normalized := make([]Template, len(templates))
	for i := range templates {
		normalized[i] = normalizeTemplate(templates[i])
	}
	sort.Slice(normalized, func(i, j int) bool { return normalized[i].ID < normalized[j].ID })
	if issues := ValidateSet(normalized); len(issues) > 0 {
		return nil, ArchiveMetadata{}, archiveError(ArchiveCodeInvalidTemplate, strings.Join(issues, "; "))
	}

	items := make([]ArchiveManifestItem, 0, len(normalized))
	payloads := make([][]byte, 0, len(normalized))
	templateIDs := make([]string, 0, len(normalized))
	for _, t := range normalized {
		raw, err := canonicalTemplateBytes(t)
		if err != nil {
			return nil, ArchiveMetadata{}, archiveError(ArchiveCodeInvalidTemplate, fmt.Sprintf("encode template %q failed", t.ID))
		}
		items = append(items, ArchiveManifestItem{
			Path:        templatePath(t.ID),
			TemplateID:  t.ID,
			ContentHash: sha256Prefixed(raw),
		})
		payloads = append(payloads, raw)
		templateIDs = append(templateIDs, t.ID)
	}

	seed := make([]byte, 0, len(items)*100)
	for _, item := range items {
		seed = append(seed, item.Path...)
		seed = append(seed, '\x00')
		seed = append(seed, item.ContentHash...)
		seed = append(seed, '\n')
	}
	seedSum := sha256.Sum256(seed)
	archiveID := "tta_" + hex.EncodeToString(seedSum[:8])

	manifest := ArchiveManifest{
		ArchiveFormat: ArchiveFormat,
		FormatVersion: ArchiveFormatVersion,
		ArchiveID:     archiveID,
		CreatedAt:     time.Unix(0, 0).UTC().Format(time.RFC3339),
		Items:         items,
	}
	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		return nil, ArchiveMetadata{}, archiveError(ArchiveCodeInvalid, "encode archive manifest failed")
	}

	var checksums strings.Builder
	fmt.Fprintf(&checksums, "%s  manifest.json\n", strings.TrimPrefix(sha256Prefixed(manifestBytes), "sha256:"))
	for i, item := range items {
		fmt.Fprintf(&checksums, "%s  %s\n", strings.TrimPrefix(sha256Prefixed(payloads[i]), "sha256:"), item.Path)
	}

	entries := []struct {
		name string
		data []byte
	}{
		{name: "checksums.sha256", data: []byte(checksums.String())},
		{name: "manifest.json", data: manifestBytes},
	}
	for i, item := range items {
		entries = append(entries, struct {
			name string
			data []byte
		}{name: item.Path, data: payloads[i]})
	}

	var out bytes.Buffer
	zw := zip.NewWriter(&out)
	for _, entry := range entries {
		header := &zip.FileHeader{Name: entry.name, Method: zip.Store, Modified: time.Unix(0, 0).UTC()}
		writer, err := zw.CreateHeader(header)
		if err != nil {
			return nil, ArchiveMetadata{}, archiveError(ArchiveCodeInvalid, fmt.Sprintf("write archive entry %s failed", entry.name))
		}
		if _, err := writer.Write(entry.data); err != nil {
			return nil, ArchiveMetadata{}, archiveError(ArchiveCodeInvalid, fmt.Sprintf("write archive entry %s failed", entry.name))
		}
	}
	if err := zw.Close(); err != nil {
		return nil, ArchiveMetadata{}, archiveError(ArchiveCodeInvalid, "close archive failed")
	}
	archive := out.Bytes()
	if len(archive) > MaxArchiveBytes {
		return nil, ArchiveMetadata{}, archiveError(ArchiveCodeTooLarge, "task template archive exceeds size limit")
	}
	return archive, ArchiveMetadata{
		ArchiveHash: sha256Prefixed(archive),
		ArchiveID:   archiveID,
		FileName:    archiveID + ".ttarchive.zip",
		Count:       len(items),
		TemplateIDs: templateIDs,
	}, nil
}

// InspectArchive verifies an archive completely without writing anything.
// Every path, size, checksum, manifest field, template schema and relation is
// checked before any template is returned.
func InspectArchive(archive []byte) (*InspectionResult, error) {
	if len(archive) == 0 {
		return nil, archiveError(ArchiveCodeRequired, "task template archive file is required")
	}
	if len(archive) > MaxArchiveBytes {
		return nil, archiveError(ArchiveCodeTooLarge, "task template archive exceeds size limit")
	}
	zr, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		return nil, archiveError(ArchiveCodeInvalid, "task template archive is not a valid ZIP file")
	}
	if len(zr.File) == 0 || len(zr.File) > MaxArchiveEntries {
		return nil, archiveError(ArchiveCodeInvalid, "task template archive has an invalid number of files")
	}

	entries := make(map[string][]byte, len(zr.File))
	var extracted int64
	for _, file := range zr.File {
		if !safeArchivePath(file.Name) || file.FileInfo().IsDir() || file.FileInfo().Mode()&os.ModeSymlink != 0 {
			return nil, archiveError(ArchiveCodeInvalid, "task template archive contains an unsafe file path")
		}
		if strings.ContainsRune(file.Name, 0) {
			return nil, archiveError(ArchiveCodeInvalid, "task template archive contains an unsafe file path")
		}
		if _, exists := entries[file.Name]; exists {
			return nil, archiveError(ArchiveCodeInvalid, "task template archive contains duplicate files")
		}
		if file.Method != zip.Store && file.Method != zip.Deflate {
			return nil, archiveError(ArchiveCodeUnsupported, "task template archive uses an unsupported compression method")
		}
		if file.UncompressedSize64 > MaxExtractedBytes || extracted+int64(file.UncompressedSize64) > MaxExtractedBytes {
			return nil, archiveError(ArchiveCodeTooLarge, "task template archive exceeds size limit when extracted")
		}
		reader, err := file.Open()
		if err != nil {
			return nil, archiveError(ArchiveCodeInvalid, "unable to read task template archive file")
		}
		remaining := MaxExtractedBytes - extracted
		data, readErr := io.ReadAll(io.LimitReader(reader, remaining+1))
		closeErr := reader.Close()
		if readErr != nil || closeErr != nil || int64(len(data)) > remaining {
			return nil, archiveError(ArchiveCodeTooLarge, "task template archive exceeds size limit when extracted")
		}
		extracted += int64(len(data))
		entries[file.Name] = data
	}

	manifestRaw, hasManifest := entries["manifest.json"]
	checksumsRaw, hasChecksums := entries["checksums.sha256"]
	if !hasManifest || !hasChecksums {
		return nil, archiveError(ArchiveCodeUnsupported, "task template archive is missing required files")
	}
	if len(manifestRaw) > MaxManifestBytes || len(checksumsRaw) > MaxChecksumsBytes {
		return nil, archiveError(ArchiveCodeTooLarge, "task template archive metadata exceeds size limit")
	}
	manifest, err := parseArchiveManifest(manifestRaw)
	if err != nil {
		return nil, err
	}
	checksums, err := parseChecksums(checksumsRaw)
	if err != nil {
		return nil, err
	}
	if len(checksums) != 1+len(manifest.Items) {
		return nil, archiveError(ArchiveCodeChecksum, "task template archive checksum list does not match the manifest")
	}
	if checksums["manifest.json"] != sha256Prefixed(manifestRaw) {
		return nil, archiveError(ArchiveCodeChecksum, "task template archive manifest checksum mismatch")
	}
	if len(entries) != 2+len(manifest.Items) {
		return nil, archiveError(ArchiveCodeInvalid, "task template archive files do not match the manifest")
	}

	templates := make([]Template, 0, len(manifest.Items))
	seenIDs := make(map[string]bool, len(manifest.Items))
	for _, item := range manifest.Items {
		raw, exists := entries[item.Path]
		if !exists {
			return nil, archiveError(ArchiveCodeInvalid, "task template archive is missing a declared template")
		}
		if len(raw) > MaxTemplateFileSize {
			return nil, archiveError(ArchiveCodeTooLarge, "task template archive entry exceeds size limit")
		}
		if checksums[item.Path] != item.ContentHash || sha256Prefixed(raw) != item.ContentHash {
			return nil, archiveError(ArchiveCodeChecksum, "task template archive content checksum mismatch")
		}
		tmpl, err := parseTemplateJSON(raw)
		if err != nil {
			return nil, err
		}
		if tmpl.ID != item.TemplateID {
			return nil, archiveError(ArchiveCodeInvalidTemplate, "task template archive manifest id does not match template content")
		}
		if seenIDs[tmpl.ID] {
			return nil, archiveError(ArchiveCodeInvalidTemplate, "task template archive repeats a template id")
		}
		seenIDs[tmpl.ID] = true
		templates = append(templates, tmpl)
	}
	if issues := ValidateSet(templates); len(issues) > 0 {
		return nil, archiveError(ArchiveCodeInvalidTemplate, strings.Join(issues, "; "))
	}
	return &InspectionResult{
		ArchiveHash: sha256Prefixed(archive),
		ArchiveID:   manifest.ArchiveID,
		Manifest:    manifest,
		Templates:   templates,
	}, nil
}

func parseArchiveManifest(raw []byte) (ArchiveManifest, error) {
	var manifest ArchiveManifest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&manifest); err != nil {
		return ArchiveManifest{}, archiveError(ArchiveCodeInvalid, "task template archive manifest is not valid JSON")
	}
	if err := consumeJSONEnd(dec); err != nil {
		return ArchiveManifest{}, archiveError(ArchiveCodeInvalid, "task template archive manifest has trailing data")
	}
	if manifest.ArchiveFormat != ArchiveFormat || manifest.FormatVersion != ArchiveFormatVersion {
		return ArchiveManifest{}, archiveError(ArchiveCodeUnsupported, "task template archive format is not supported")
	}
	if !archiveIDPattern.MatchString(manifest.ArchiveID) {
		return ArchiveManifest{}, archiveError(ArchiveCodeInvalid, "task template archive id is invalid")
	}
	if _, err := time.Parse(time.RFC3339, manifest.CreatedAt); err != nil {
		return ArchiveManifest{}, archiveError(ArchiveCodeInvalid, "task template archive timestamp is invalid")
	}
	if len(manifest.Items) == 0 || len(manifest.Items) > MaxTemplates {
		return ArchiveManifest{}, archiveError(ArchiveCodeInvalid, "task template archive item count is invalid")
	}
	seenPaths := make(map[string]bool, len(manifest.Items))
	seenIDs := make(map[string]bool, len(manifest.Items))
	for _, item := range manifest.Items {
		if !isKebabID(item.TemplateID) || !safeTemplatePath(item.Path) || item.Path != templatePath(item.TemplateID) {
			return ArchiveManifest{}, archiveError(ArchiveCodeInvalid, "task template archive manifest path is invalid")
		}
		if !validPrefixedHash(item.ContentHash) {
			return ArchiveManifest{}, archiveError(ArchiveCodeInvalid, "task template archive manifest hash is invalid")
		}
		if seenPaths[item.Path] || seenIDs[item.TemplateID] {
			return ArchiveManifest{}, archiveError(ArchiveCodeInvalid, "task template archive manifest repeats an item")
		}
		seenPaths[item.Path] = true
		seenIDs[item.TemplateID] = true
	}
	// Require manifest items in sorted id order so a reordered-but-equivalent
	// archive is rejected rather than silently canonicalised.
	for i := 1; i < len(manifest.Items); i++ {
		if manifest.Items[i-1].TemplateID >= manifest.Items[i].TemplateID {
			return ArchiveManifest{}, archiveError(ArchiveCodeInvalid, "task template archive manifest is not ordered")
		}
	}
	return manifest, nil
}

func parseTemplateJSON(raw []byte) (Template, error) {
	if len(raw) == 0 || len(raw) > MaxTemplateFileSize {
		return Template{}, archiveError(ArchiveCodeInvalidTemplate, "task template entry has an invalid size")
	}
	var tmpl Template
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&tmpl); err != nil {
		return Template{}, archiveError(ArchiveCodeInvalidTemplate, "task template entry is not valid JSON")
	}
	if err := consumeJSONEnd(dec); err != nil {
		return Template{}, archiveError(ArchiveCodeInvalidTemplate, "task template entry has trailing data")
	}
	if issues := ValidateTemplate(tmpl); len(issues) > 0 {
		return Template{}, archiveError(ArchiveCodeInvalidTemplate, strings.Join(issues, "; "))
	}
	return tmpl, nil
}

func parseChecksums(raw []byte) (map[string]string, error) {
	text := string(raw)
	if text == "" || !strings.HasSuffix(text, "\n") {
		return nil, archiveError(ArchiveCodeChecksum, "task template archive checksum format is invalid")
	}
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	entries := make(map[string]string, len(lines))
	for _, line := range lines {
		parts := strings.SplitN(line, "  ", 2)
		if len(parts) != 2 || !hexHashPattern.MatchString(parts[0]) || !safeArchivePath(parts[1]) {
			return nil, archiveError(ArchiveCodeChecksum, "task template archive checksum format is invalid")
		}
		if _, exists := entries[parts[1]]; exists {
			return nil, archiveError(ArchiveCodeChecksum, "task template archive checksum is repeated")
		}
		entries[parts[1]] = "sha256:" + parts[0]
	}
	return entries, nil
}

func consumeJSONEnd(dec *json.Decoder) error {
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return fmt.Errorf("multiple JSON values")
		}
		return err
	}
	return nil
}

func safeArchivePath(name string) bool {
	if name == "" || strings.ContainsAny(name, "\\\x00") || strings.HasPrefix(name, "/") {
		return false
	}
	if path.Clean(name) != name || name == "." || name == ".." || strings.HasPrefix(name, "../") {
		return false
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func safeTemplatePath(name string) bool {
	if !safeArchivePath(name) || !strings.HasPrefix(name, "templates/") {
		return false
	}
	rest := strings.TrimPrefix(name, "templates/")
	return rest != "" && !strings.Contains(rest, "/") && strings.HasSuffix(rest, ".json")
}
