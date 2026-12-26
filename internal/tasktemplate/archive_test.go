package tasktemplate

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

func extraTemplateSet() []Template {
	recon := minimalTemplate("custom-recon")
	recon.Tags = []string{"custom", "recon"}
	review := minimalTemplate("custom-review")
	review.Relations = []Relation{{Kind: RelationPrerequisite, Target: "custom-recon"}}
	recon.Relations = []Relation{{Kind: RelationFollowUp, Target: "custom-review"}}
	return []Template{recon, review}
}

type testZipEntry struct {
	name   string
	data   []byte
	mode   os.FileMode
	method uint16
}

func buildTestZip(t *testing.T, entries []testZipEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, entry := range entries {
		header := &zip.FileHeader{Name: entry.name, Method: entry.method, Modified: time.Unix(0, 0).UTC()}
		if entry.mode != 0 {
			header.SetMode(entry.mode)
		}
		w, err := zw.CreateHeader(header)
		if err != nil {
			t.Fatalf("create zip entry %q: %v", entry.name, err)
		}
		if _, err := w.Write(entry.data); err != nil {
			t.Fatalf("write zip entry %q: %v", entry.name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}
	return buf.Bytes()
}

func extractTestZip(t *testing.T, archive []byte) map[string][]byte {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		t.Fatalf("open test zip: %v", err)
	}
	out := make(map[string][]byte, len(zr.File))
	for _, file := range zr.File {
		rc, err := file.Open()
		if err != nil {
			t.Fatalf("open zip file %q: %v", file.Name, err)
		}
		data, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			t.Fatalf("read zip file %q: %v", file.Name, err)
		}
		out[file.Name] = data
	}
	return out
}

func zipFromMap(t *testing.T, entries map[string][]byte) []byte {
	t.Helper()
	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}
	sort.Strings(names)
	zipEntries := make([]testZipEntry, 0, len(names))
	for _, name := range names {
		zipEntries = append(zipEntries, testZipEntry{name: name, data: entries[name]})
	}
	return buildTestZip(t, zipEntries)
}

func recomputeTestChecksums(t *testing.T, entries map[string][]byte) {
	t.Helper()
	names := make([]string, 0, len(entries))
	for name := range entries {
		if name == "checksums.sha256" {
			continue
		}
		names = append(names, name)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, name := range names {
		sum := sha256.Sum256(entries[name])
		fmt.Fprintf(&b, "%x  %s\n", sum[:], name)
	}
	entries["checksums.sha256"] = []byte(b.String())
}

func mutateManifest(t *testing.T, entries map[string][]byte, fn func(*ArchiveManifest)) {
	t.Helper()
	var manifest ArchiveManifest
	if err := json.Unmarshal(entries["manifest.json"], &manifest); err != nil {
		t.Fatalf("parse test manifest: %v", err)
	}
	fn(&manifest)
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatalf("marshal test manifest: %v", err)
	}
	entries["manifest.json"] = raw
}

func replaceTestTemplate(t *testing.T, entries map[string][]byte, id string, raw []byte) {
	t.Helper()
	path := templatePath(id)
	entries[path] = raw
	mutateManifest(t, entries, func(m *ArchiveManifest) {
		for i := range m.Items {
			if m.Items[i].TemplateID == id {
				m.Items[i].ContentHash = sha256Prefixed(raw)
			}
		}
	})
	recomputeTestChecksums(t, entries)
}

func TestExportArchiveIsDeterministicAndInspectable(t *testing.T) {
	set := extraTemplateSet()
	first, firstMeta, err := ExportArchive(set)
	if err != nil {
		t.Fatalf("ExportArchive: %v", err)
	}
	second, secondMeta, err := ExportArchive([]Template{set[1], set[0]})
	if err != nil {
		t.Fatalf("ExportArchive reversed: %v", err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("export is not deterministic across template order")
	}
	if firstMeta.ArchiveHash != secondMeta.ArchiveHash || firstMeta.ArchiveID != secondMeta.ArchiveID {
		t.Fatalf("metadata differs: %#v vs %#v", firstMeta, secondMeta)
	}
	if !strings.HasPrefix(firstMeta.ArchiveHash, "sha256:") || !validPrefixedHash(firstMeta.ArchiveHash) {
		t.Fatalf("archive hash = %q", firstMeta.ArchiveHash)
	}
	if !archiveIDPattern.MatchString(firstMeta.ArchiveID) {
		t.Fatalf("archive id = %q", firstMeta.ArchiveID)
	}
	if firstMeta.FileName != firstMeta.ArchiveID+".ttarchive.zip" {
		t.Fatalf("file name = %q", firstMeta.FileName)
	}
	if firstMeta.Count != 2 || strings.Join(firstMeta.TemplateIDs, ",") != "custom-recon,custom-review" {
		t.Fatalf("metadata = %#v", firstMeta)
	}

	zr, err := zip.NewReader(bytes.NewReader(first), int64(len(first)))
	if err != nil {
		t.Fatalf("open exported archive: %v", err)
	}
	wantNames := []string{"checksums.sha256", "manifest.json", "templates/custom-recon.json", "templates/custom-review.json"}
	if len(zr.File) != len(wantNames) {
		t.Fatalf("zip entry count = %d, want %d", len(zr.File), len(wantNames))
	}
	for i, file := range zr.File {
		if file.Name != wantNames[i] {
			t.Fatalf("entry %d = %q, want %q", i, file.Name, wantNames[i])
		}
		if file.Method != zip.Store {
			t.Fatalf("entry %q method = %d, want Store", file.Name, file.Method)
		}
	}

	inspected, err := InspectArchive(first)
	if err != nil {
		t.Fatalf("InspectArchive: %v", err)
	}
	if inspected.ArchiveHash != firstMeta.ArchiveHash || inspected.ArchiveID != firstMeta.ArchiveID {
		t.Fatalf("inspection metadata = %#v", inspected)
	}
	if len(inspected.Templates) != 2 {
		t.Fatalf("inspected templates = %d, want 2", len(inspected.Templates))
	}
	if inspected.Manifest.CreatedAt != "1970-01-01T00:00:00Z" {
		t.Fatalf("created_at = %q, want epoch for determinism", inspected.Manifest.CreatedAt)
	}
	if inspected.Manifest.ArchiveFormat != ArchiveFormat || inspected.Manifest.FormatVersion != ArchiveFormatVersion {
		t.Fatalf("manifest format = %#v", inspected.Manifest)
	}
	if inspected.Templates[0].ID != "custom-recon" || inspected.Templates[1].ID != "custom-review" {
		t.Fatalf("inspected ids = %q, %q", inspected.Templates[0].ID, inspected.Templates[1].ID)
	}
}

func TestExportArchiveCanonicalizesFieldOrder(t *testing.T) {
	base := minimalTemplate("order-task")
	other := minimalTemplate("second-order-task")
	base.Tags = []string{"b-tag", "a-tag"}
	base.RecommendedTools = []string{"nmap", "ffuf"}
	base.RecommendedWordlists = []string{"params-common", "paths-common"}
	base.Relations = []Relation{
		{Kind: RelationRelated, Target: "second-order-task"},
		{Kind: RelationFollowUp, Target: "second-order-task"},
	}
	reordered := base
	reordered.Tags = []string{"a-tag", "b-tag"}
	reordered.RecommendedTools = []string{"ffuf", "nmap"}
	reordered.RecommendedWordlists = []string{"paths-common", "params-common"}
	reordered.Relations = []Relation{
		{Kind: RelationFollowUp, Target: "second-order-task"},
		{Kind: RelationRelated, Target: "second-order-task"},
	}
	first, _, err := ExportArchive([]Template{base, other})
	if err != nil {
		t.Fatalf("export base: %v", err)
	}
	second, _, err := ExportArchive([]Template{other, reordered})
	if err != nil {
		t.Fatalf("export reordered: %v", err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("field ordering changed exported bytes")
	}
}

func TestExportArchiveValidationAndErrors(t *testing.T) {
	if _, _, err := ExportArchive(nil); ArchiveErrorCode(err) != ArchiveCodeRequired {
		t.Fatalf("empty export error = %v (code %q)", err, ArchiveErrorCode(err))
	}
	if _, _, err := ExportArchive(make([]Template, MaxTemplates+1)); ArchiveErrorCode(err) != ArchiveCodeTooLarge {
		t.Fatalf("too many export error = %v (code %q)", err, ArchiveErrorCode(err))
	}
	invalid := minimalTemplate("bad-task")
	invalid.Category = "nope"
	if _, _, err := ExportArchive([]Template{invalid}); ArchiveErrorCode(err) != ArchiveCodeInvalidTemplate {
		t.Fatalf("invalid export error = %v (code %q)", err, ArchiveErrorCode(err))
	}
	duplicate := []Template{minimalTemplate("dup-task"), minimalTemplate("dup-task")}
	if _, _, err := ExportArchive(duplicate); ArchiveErrorCode(err) != ArchiveCodeInvalidTemplate {
		t.Fatalf("duplicate export error = %v", err)
	}
	// A subset with an unresolved relation target must not be exported.
	triage, ok := GetBuiltin("findings-triage")
	if !ok {
		t.Fatal("findings-triage missing")
	}
	if _, _, err := ExportArchive([]Template{triage}); ArchiveErrorCode(err) != ArchiveCodeInvalidTemplate || !strings.Contains(err.Error(), "unknown template") {
		t.Fatalf("orphan subset export error = %v", err)
	}
	retest, _ := GetBuiltin("regression-retest")
	archive, meta, err := ExportArchive([]Template{triage, retest})
	if err != nil {
		t.Fatalf("closed pair export failed: %v", err)
	}
	if meta.Count != 2 {
		t.Fatalf("closed pair count = %d", meta.Count)
	}
	if _, err := InspectArchive(archive); err != nil {
		t.Fatalf("inspect closed pair: %v", err)
	}
}

func TestInspectArchiveRejectsHostileOrCorruptArchives(t *testing.T) {
	valid, _, err := ExportArchive(extraTemplateSet())
	if err != nil {
		t.Fatalf("export valid archive: %v", err)
	}

	assertCode := func(t *testing.T, archive []byte, want string, wantSubstr string) {
		t.Helper()
		_, err := InspectArchive(archive)
		if err == nil {
			t.Fatalf("InspectArchive accepted archive; want error %s", want)
		}
		if got := ArchiveErrorCode(err); got != want {
			t.Fatalf("error code = %q (%v), want %q", got, err, want)
		}
		if wantSubstr != "" && !strings.Contains(err.Error(), wantSubstr) {
			t.Fatalf("error %q missing substring %q", err.Error(), wantSubstr)
		}
	}

	t.Run("empty", func(t *testing.T) {
		assertCode(t, nil, ArchiveCodeRequired, "required")
	})
	t.Run("oversized archive", func(t *testing.T) {
		assertCode(t, make([]byte, MaxArchiveBytes+1), ArchiveCodeTooLarge, "exceeds size limit")
	})
	t.Run("not a zip", func(t *testing.T) {
		assertCode(t, []byte("not a zip"), ArchiveCodeInvalid, "not a valid ZIP")
	})
	t.Run("missing required files", func(t *testing.T) {
		assertCode(t, buildTestZip(t, []testZipEntry{{name: "manifest.json", data: []byte("{}")}}), ArchiveCodeUnsupported, "missing required")
	})
	t.Run("unsafe traversal path", func(t *testing.T) {
		archive := buildTestZip(t, []testZipEntry{
			{name: "manifest.json", data: []byte("{}")},
			{name: "checksums.sha256", data: []byte("x")},
			{name: "../evil.txt", data: []byte("x")},
		})
		assertCode(t, archive, ArchiveCodeInvalid, "unsafe file path")
	})
	t.Run("absolute path", func(t *testing.T) {
		archive := buildTestZip(t, []testZipEntry{
			{name: "manifest.json", data: []byte("{}")},
			{name: "checksums.sha256", data: []byte("x")},
			{name: "/evil.txt", data: []byte("x")},
		})
		assertCode(t, archive, ArchiveCodeInvalid, "unsafe file path")
	})
	t.Run("backslash path", func(t *testing.T) {
		archive := buildTestZip(t, []testZipEntry{
			{name: "manifest.json", data: []byte("{}")},
			{name: "checksums.sha256", data: []byte("x")},
			{name: `templates\custom.json`, data: []byte("x")},
		})
		assertCode(t, archive, ArchiveCodeInvalid, "unsafe file path")
	})
	t.Run("duplicate entries", func(t *testing.T) {
		archive := buildTestZip(t, []testZipEntry{
			{name: "manifest.json", data: []byte("{}")},
			{name: "manifest.json", data: []byte("{}")},
		})
		assertCode(t, archive, ArchiveCodeInvalid, "duplicate files")
	})
	t.Run("symlink entry", func(t *testing.T) {
		archive := buildTestZip(t, []testZipEntry{
			{name: "manifest.json", data: []byte("{}")},
			{name: "checksums.sha256", data: []byte("x")},
			{name: "templates/custom.json", data: []byte("/etc/passwd"), mode: os.ModeSymlink | 0o777},
		})
		assertCode(t, archive, ArchiveCodeInvalid, "unsafe file path")
	})
	t.Run("directory entry", func(t *testing.T) {
		archive := buildTestZip(t, []testZipEntry{
			{name: "manifest.json", data: []byte("{}")},
			{name: "checksums.sha256", data: []byte("x")},
			{name: "templates/", data: nil, mode: os.ModeDir | 0o755},
		})
		assertCode(t, archive, ArchiveCodeInvalid, "unsafe file path")
	})
	t.Run("too many entries", func(t *testing.T) {
		entries := make([]testZipEntry, 0, MaxArchiveEntries+1)
		for i := 0; i <= MaxArchiveEntries; i++ {
			entries = append(entries, testZipEntry{name: fmt.Sprintf("f-%d", i), data: nil})
		}
		assertCode(t, buildTestZip(t, entries), ArchiveCodeInvalid, "invalid number of files")
	})
	t.Run("extracted size too large", func(t *testing.T) {
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		header := &zip.FileHeader{Name: "manifest.json", Method: zip.Deflate, Modified: time.Unix(0, 0).UTC()}
		w, err := zw.CreateHeader(header)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(make([]byte, MaxExtractedBytes+1)); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		assertCode(t, buf.Bytes(), ArchiveCodeTooLarge, "exceeds size limit when extracted")
	})
	t.Run("unsupported compression method", func(t *testing.T) {
		mutated := append([]byte(nil), valid...)
		found := 0
		for i := 0; i+12 <= len(mutated); i++ {
			switch binary.LittleEndian.Uint32(mutated[i:]) {
			case 0x04034b50:
				binary.LittleEndian.PutUint16(mutated[i+8:], 99)
				found++
			case 0x02014b50:
				binary.LittleEndian.PutUint16(mutated[i+10:], 99)
				found++
			}
		}
		if found < 8 {
			t.Fatalf("found %d zip headers, want at least 8", found)
		}
		assertCode(t, mutated, ArchiveCodeUnsupported, "unsupported compression")
	})

	t.Run("manifest checksum mismatch", func(t *testing.T) {
		entries := extractTestZip(t, valid)
		entries["manifest.json"] = bytes.Replace(entries["manifest.json"], []byte("1970-01-01T00:00:00Z"), []byte("1970-01-01T00:00:01Z"), 1)
		assertCode(t, zipFromMap(t, entries), ArchiveCodeChecksum, "manifest checksum mismatch")
	})
	t.Run("content checksum mismatch", func(t *testing.T) {
		entries := extractTestZip(t, valid)
		entries[templatePath("custom-recon")] = bytes.Replace(entries[templatePath("custom-recon")], []byte("Summary for custom-recon"), []byte("Tampered summary."), 1)
		assertCode(t, zipFromMap(t, entries), ArchiveCodeChecksum, "content checksum mismatch")
	})
	t.Run("checksum file malformed", func(t *testing.T) {
		entries := extractTestZip(t, valid)
		entries["checksums.sha256"] = []byte("not a checksum\n")
		assertCode(t, zipFromMap(t, entries), ArchiveCodeChecksum, "checksum format")
	})
	t.Run("checksum file no trailing newline", func(t *testing.T) {
		entries := extractTestZip(t, valid)
		entries["checksums.sha256"] = bytes.TrimSuffix(entries["checksums.sha256"], []byte("\n"))
		assertCode(t, zipFromMap(t, entries), ArchiveCodeChecksum, "checksum format")
	})
	t.Run("checksum duplicate line", func(t *testing.T) {
		entries := extractTestZip(t, valid)
		entries["checksums.sha256"] = append(entries["checksums.sha256"], entries["checksums.sha256"]...)
		assertCode(t, zipFromMap(t, entries), ArchiveCodeChecksum, "checksum is repeated")
	})
	t.Run("missing declared template", func(t *testing.T) {
		entries := extractTestZip(t, valid)
		delete(entries, templatePath("custom-review"))
		assertCode(t, zipFromMap(t, entries), ArchiveCodeInvalid, "do not match the manifest")
	})
	t.Run("undeclared extra file", func(t *testing.T) {
		entries := extractTestZip(t, valid)
		entries["templates/extra-task.json"] = []byte("{}")
		assertCode(t, zipFromMap(t, entries), ArchiveCodeInvalid, "do not match the manifest")
	})
	t.Run("unsupported manifest format", func(t *testing.T) {
		entries := extractTestZip(t, valid)
		mutateManifest(t, entries, func(m *ArchiveManifest) { m.ArchiveFormat = "other" })
		recomputeTestChecksums(t, entries)
		assertCode(t, zipFromMap(t, entries), ArchiveCodeUnsupported, "format is not supported")
	})
	t.Run("unsupported manifest version", func(t *testing.T) {
		entries := extractTestZip(t, valid)
		mutateManifest(t, entries, func(m *ArchiveManifest) { m.FormatVersion = "9.9" })
		recomputeTestChecksums(t, entries)
		assertCode(t, zipFromMap(t, entries), ArchiveCodeUnsupported, "format is not supported")
	})
	t.Run("manifest unknown field", func(t *testing.T) {
		entries := extractTestZip(t, valid)
		var obj map[string]any
		if err := json.Unmarshal(entries["manifest.json"], &obj); err != nil {
			t.Fatal(err)
		}
		obj["unexpected"] = true
		raw, _ := json.Marshal(obj)
		entries["manifest.json"] = raw
		recomputeTestChecksums(t, entries)
		assertCode(t, zipFromMap(t, entries), ArchiveCodeInvalid, "manifest is not valid JSON")
	})
	t.Run("manifest invalid archive id", func(t *testing.T) {
		entries := extractTestZip(t, valid)
		mutateManifest(t, entries, func(m *ArchiveManifest) { m.ArchiveID = "bad" })
		recomputeTestChecksums(t, entries)
		assertCode(t, zipFromMap(t, entries), ArchiveCodeInvalid, "archive id is invalid")
	})
	t.Run("manifest invalid timestamp", func(t *testing.T) {
		entries := extractTestZip(t, valid)
		mutateManifest(t, entries, func(m *ArchiveManifest) { m.CreatedAt = "yesterday" })
		recomputeTestChecksums(t, entries)
		assertCode(t, zipFromMap(t, entries), ArchiveCodeInvalid, "timestamp is invalid")
	})
	t.Run("manifest no items", func(t *testing.T) {
		entries := extractTestZip(t, valid)
		mutateManifest(t, entries, func(m *ArchiveManifest) { m.Items = nil })
		recomputeTestChecksums(t, entries)
		assertCode(t, zipFromMap(t, entries), ArchiveCodeInvalid, "item count is invalid")
	})
	t.Run("manifest items not ordered", func(t *testing.T) {
		entries := extractTestZip(t, valid)
		mutateManifest(t, entries, func(m *ArchiveManifest) {
			m.Items[0], m.Items[1] = m.Items[1], m.Items[0]
		})
		recomputeTestChecksums(t, entries)
		assertCode(t, zipFromMap(t, entries), ArchiveCodeInvalid, "not ordered")
	})
	t.Run("manifest repeated item", func(t *testing.T) {
		entries := extractTestZip(t, valid)
		mutateManifest(t, entries, func(m *ArchiveManifest) { m.Items[1] = m.Items[0] })
		recomputeTestChecksums(t, entries)
		assertCode(t, zipFromMap(t, entries), ArchiveCodeInvalid, "repeats an item")
	})
	t.Run("manifest path mismatch", func(t *testing.T) {
		entries := extractTestZip(t, valid)
		mutateManifest(t, entries, func(m *ArchiveManifest) {
			m.Items[0].Path = templatePath("other-task")
		})
		recomputeTestChecksums(t, entries)
		assertCode(t, zipFromMap(t, entries), ArchiveCodeInvalid, "manifest path is invalid")
	})
	t.Run("manifest invalid content hash", func(t *testing.T) {
		entries := extractTestZip(t, valid)
		mutateManifest(t, entries, func(m *ArchiveManifest) { m.Items[0].ContentHash = "sha256:xyz" })
		recomputeTestChecksums(t, entries)
		assertCode(t, zipFromMap(t, entries), ArchiveCodeInvalid, "manifest hash is invalid")
	})
	t.Run("template unknown field", func(t *testing.T) {
		entries := extractTestZip(t, valid)
		var obj map[string]any
		if err := json.Unmarshal(entries[templatePath("custom-recon")], &obj); err != nil {
			t.Fatal(err)
		}
		obj["unexpected"] = true
		raw, _ := json.Marshal(obj)
		replaceTestTemplate(t, entries, "custom-recon", raw)
		assertCode(t, zipFromMap(t, entries), ArchiveCodeInvalidTemplate, "not valid JSON")
	})
	t.Run("template trailing data", func(t *testing.T) {
		entries := extractTestZip(t, valid)
		raw := append(append([]byte(nil), entries[templatePath("custom-recon")]...), []byte("{}")...)
		replaceTestTemplate(t, entries, "custom-recon", raw)
		assertCode(t, zipFromMap(t, entries), ArchiveCodeInvalidTemplate, "trailing data")
	})
	t.Run("template empty", func(t *testing.T) {
		entries := extractTestZip(t, valid)
		replaceTestTemplate(t, entries, "custom-recon", nil)
		assertCode(t, zipFromMap(t, entries), ArchiveCodeInvalidTemplate, "invalid size")
	})
	t.Run("template invalid shape", func(t *testing.T) {
		entries := extractTestZip(t, valid)
		bad := minimalTemplate("custom-recon")
		bad.Instruction = ""
		raw, _ := json.Marshal(bad)
		replaceTestTemplate(t, entries, "custom-recon", raw)
		assertCode(t, zipFromMap(t, entries), ArchiveCodeInvalidTemplate, "instruction")
	})
	t.Run("template id mismatch", func(t *testing.T) {
		entries := extractTestZip(t, valid)
		other := minimalTemplate("different-task")
		raw, _ := json.Marshal(other)
		replaceTestTemplate(t, entries, "custom-recon", raw)
		assertCode(t, zipFromMap(t, entries), ArchiveCodeInvalidTemplate, "does not match template content")
	})
	t.Run("template unknown relation target", func(t *testing.T) {
		entries := extractTestZip(t, valid)
		bad := minimalTemplate("custom-recon")
		bad.Relations = []Relation{{Kind: RelationFollowUp, Target: "custom-review"}, {Kind: RelationRelated, Target: "missing-task"}}
		raw, _ := json.Marshal(bad)
		replaceTestTemplate(t, entries, "custom-recon", raw)
		assertCode(t, zipFromMap(t, entries), ArchiveCodeInvalidTemplate, "unknown template")
	})
	t.Run("template relation cycle", func(t *testing.T) {
		entries := extractTestZip(t, valid)
		recon := minimalTemplate("custom-recon")
		recon.Relations = []Relation{{Kind: RelationFollowUp, Target: "custom-review"}}
		review := minimalTemplate("custom-review")
		review.Relations = []Relation{{Kind: RelationFollowUp, Target: "custom-recon"}}
		rawRecon, _ := json.Marshal(recon)
		rawReview, _ := json.Marshal(review)
		replaceTestTemplate(t, entries, "custom-recon", rawRecon)
		replaceTestTemplate(t, entries, "custom-review", rawReview)
		assertCode(t, zipFromMap(t, entries), ArchiveCodeInvalidTemplate, "cycle")
	})
	t.Run("template file too large", func(t *testing.T) {
		entries := extractTestZip(t, valid)
		big := bytes.Repeat([]byte("a"), MaxTemplateFileSize+1)
		replaceTestTemplate(t, entries, "custom-recon", big)
		assertCode(t, zipFromMap(t, entries), ArchiveCodeTooLarge, "entry exceeds size limit")
	})
	t.Run("manifest file too large", func(t *testing.T) {
		entries := extractTestZip(t, valid)
		entries["manifest.json"] = bytes.Repeat([]byte(" "), MaxManifestBytes+1)
		assertCode(t, zipFromMap(t, entries), ArchiveCodeTooLarge, "metadata exceeds size limit")
	})
	t.Run("checksums file too large", func(t *testing.T) {
		entries := extractTestZip(t, valid)
		entries["checksums.sha256"] = bytes.Repeat([]byte(" "), MaxChecksumsBytes+1)
		assertCode(t, zipFromMap(t, entries), ArchiveCodeTooLarge, "metadata exceeds size limit")
	})
}

func TestImportArchiveToDirLifecycle(t *testing.T) {
	archive, meta, err := ExportArchive(extraTemplateSet())
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	target := filepath.Join(t.TempDir(), "nested", "templates")
	result, err := ImportArchiveToDir(archive, target, false)
	if err != nil {
		t.Fatalf("ImportArchiveToDir: %v", err)
	}
	if result.Dir != target || result.ArchiveID != meta.ArchiveID || result.ArchiveHash != meta.ArchiveHash {
		t.Fatalf("result metadata = %#v", result)
	}
	if strings.Join(result.Imported, ",") != "custom-recon,custom-review" || len(result.Replaced) != 0 || len(result.Unchanged) != 0 || result.Total != 2 {
		t.Fatalf("import result = %#v", result)
	}
	for _, id := range []string{"custom-recon", "custom-review"} {
		raw, err := os.ReadFile(filepath.Join(target, id+".json"))
		if err != nil {
			t.Fatalf("read imported %s: %v", id, err)
		}
		if !bytes.HasSuffix(raw, []byte("\n")) {
			t.Fatalf("imported %s missing trailing newline", id)
		}
	}
	catalog, err := LoadCatalog(target)
	if err != nil {
		t.Fatalf("LoadCatalog imported dir: %v", err)
	}
	if tmpl, ok := catalog.Get("custom-recon"); !ok || tmpl.Title != "Task custom-recon" || !catalog.IsOperator("custom-recon") {
		t.Fatalf("imported template = %#v, ok=%v", tmpl, ok)
	}
	if _, ok := catalog.Get("web-app-baseline"); !ok {
		t.Fatal("builtin lost after operator load")
	}

	// Re-importing the same archive is idempotent.
	again, err := ImportArchiveToDir(archive, target, false)
	if err != nil {
		t.Fatalf("idempotent import: %v", err)
	}
	if len(again.Imported) != 0 || len(again.Replaced) != 0 || strings.Join(again.Unchanged, ",") != "custom-recon,custom-review" || again.Total != 2 {
		t.Fatalf("idempotent result = %#v", again)
	}

	// A divergent archive is refused without overwrite and leaves the directory untouched.
	changed := extraTemplateSet()
	changed[0].Title = "Changed Recon Title"
	changedArchive, _, err := ExportArchive(changed)
	if err != nil {
		t.Fatalf("export changed: %v", err)
	}
	before, _ := os.ReadFile(filepath.Join(target, "custom-recon.json"))
	if _, err := ImportArchiveToDir(changedArchive, target, false); ArchiveErrorCode(err) != ArchiveCodeConflict {
		t.Fatalf("conflict import error = %v (code %q)", err, ArchiveErrorCode(err))
	}
	after, _ := os.ReadFile(filepath.Join(target, "custom-recon.json"))
	if !bytes.Equal(before, after) {
		t.Fatal("conflict import modified existing file")
	}
	replaced, err := ImportArchiveToDir(changedArchive, target, true)
	if err != nil {
		t.Fatalf("overwrite import: %v", err)
	}
	if len(replaced.Imported) != 0 || strings.Join(replaced.Replaced, ",") != "custom-recon" || strings.Join(replaced.Unchanged, ",") != "custom-review" || replaced.Total != 2 {
		t.Fatalf("overwrite result = %#v", replaced)
	}
	catalog, err = LoadCatalog(target)
	if err != nil {
		t.Fatalf("LoadCatalog after overwrite: %v", err)
	}
	if tmpl, _ := catalog.Get("custom-recon"); tmpl.Title != "Changed Recon Title" {
		t.Fatalf("overwrite did not replace template: %#v", tmpl)
	}
}

func TestImportArchiveToDirPreservesUnrelatedTemplates(t *testing.T) {
	dir := t.TempDir()
	other := minimalTemplate("operator-other")
	raw, _ := json.Marshal(other)
	if err := os.WriteFile(filepath.Join(dir, "operator-other.json"), append(raw, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	archive, _, err := ExportArchive(extraTemplateSet())
	if err != nil {
		t.Fatal(err)
	}
	result, err := ImportArchiveToDir(archive, dir, false)
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	if result.Total != 3 || len(result.Imported) != 2 {
		t.Fatalf("result = %#v", result)
	}
	if _, err := os.Stat(filepath.Join(dir, "operator-other.json")); err != nil {
		t.Fatalf("unrelated template removed: %v", err)
	}
}

func TestImportArchiveToDirRefusesFailuresAtomically(t *testing.T) {
	validArchive, _, err := ExportArchive(extraTemplateSet())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ImportArchiveToDir(validArchive, "   ", false); ArchiveErrorCode(err) != ArchiveCodeRequired {
		t.Fatalf("empty dir error = %v", err)
	}

	// Built-in id collisions are refused before the target is created.
	builtinArchive, _, err := ExportArchive(Builtins())
	if err != nil {
		t.Fatal(err)
	}
	collisionDir := filepath.Join(t.TempDir(), "collision")
	if _, err := ImportArchiveToDir(builtinArchive, collisionDir, false); ArchiveErrorCode(err) != ArchiveCodeBuiltinCollision {
		t.Fatalf("builtin collision error = %v (code %q)", err, ArchiveErrorCode(err))
	}
	if _, err := os.Stat(collisionDir); !os.IsNotExist(err) {
		t.Fatalf("collision dir should not exist, stat err = %v", err)
	}

	// Invalid archive never creates the target directory.
	badDir := filepath.Join(t.TempDir(), "bad")
	if _, err := ImportArchiveToDir([]byte("not a zip"), badDir, false); ArchiveErrorCode(err) != ArchiveCodeInvalid {
		t.Fatalf("invalid archive error = %v", err)
	}
	if _, err := os.Stat(badDir); !os.IsNotExist(err) {
		t.Fatalf("invalid import created dir: %v", err)
	}

	// An existing directory that would become an invalid catalog is not written.
	brokenDir := t.TempDir()
	broken := minimalTemplate("broken-task")
	broken.Relations = []Relation{{Kind: RelationRelated, Target: "missing-task"}}
	raw, _ := json.Marshal(broken)
	if err := os.WriteFile(filepath.Join(brokenDir, "broken-task.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ImportArchiveToDir(validArchive, brokenDir, false); ArchiveErrorCode(err) != ArchiveCodeInvalidCatalog {
		t.Fatalf("invalid catalog import error = %v (code %q)", err, ArchiveErrorCode(err))
	}
	if _, err := os.Stat(filepath.Join(brokenDir, "custom-recon.json")); !os.IsNotExist(err) {
		t.Fatalf("invalid catalog import wrote a file: %v", err)
	}

	// A malformed existing directory fails closed as well.
	malformedDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(malformedDir, "bad.json"), []byte("{"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ImportArchiveToDir(validArchive, malformedDir, false); err == nil {
		t.Fatal("malformed directory accepted")
	}
	if _, err := os.Stat(filepath.Join(malformedDir, "custom-recon.json")); !os.IsNotExist(err) {
		t.Fatalf("malformed dir import wrote a file: %v", err)
	}
}
