// Package publication implements content-addressed, idempotent publication of a
// set of artifacts (an "evidence bundle").
//
// Publishing is atomic, byte-exact and idempotent: files are written with the
// atomic writer (temp file + rename, symlink destinations refused), a manifest
// records each file's SHA-256 and the digest of the whole set, and re-driving
// the same publication adopts an existing byte-identical result instead of
// rewriting it — or conflict-fails on a divergent one, so a lost
// acknowledgement cannot silently clobber a good publication with a bad one.
package publication

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"kestrel/internal/atomicfile"
)

// ManifestFilename is the fixed name of the publication manifest.
const ManifestFilename = "PUBLICATION.json"

// ManifestVersion is bumped when the manifest shape changes incompatibly.
const ManifestVersion = 1

// Entry describes one published artifact.
type Entry struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// Manifest is the content-addressed record of a publication.
type Manifest struct {
	Version   int       `json:"version"`
	Digest    string    `json:"digest"`
	Root      string    `json:"root,omitempty"`
	Entries   []Entry   `json:"entries"`
	CreatedAt time.Time `json:"created_at"`
}

// Options tunes a Publish call.
type Options struct {
	// Force overwrites a divergent existing publication instead of conflict-failing.
	Force bool
	// Root is an optional label stored in the manifest (not a filesystem path).
	Root string
}

// Publish writes artifacts (relative path -> content) beneath dir together with
// a manifest. It returns the manifest and whether an existing byte-identical
// publication was adopted. A divergent existing publication is a conflict
// error unless opts.Force is set.
func Publish(dir string, artifacts map[string][]byte, opts Options) (*Manifest, bool, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return nil, false, fmt.Errorf("publication: empty destination directory")
	}
	if info, err := os.Lstat(dir); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return nil, false, fmt.Errorf("publication: refusing to publish into symlink %q", dir)
	}

	manifest, err := buildManifest(artifacts, opts.Root)
	if err != nil {
		return nil, false, err
	}

	existing, err := readManifest(dir)
	if err != nil {
		return nil, false, err
	}
	if existing != nil {
		if existing.Digest == manifest.Digest {
			// Idempotent re-drive: adopt the byte-identical publication as-is.
			return existing, true, nil
		}
		if !opts.Force {
			return nil, false, &ConflictError{Existing: existing.Digest, Incoming: manifest.Digest}
		}
	}

	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, false, fmt.Errorf("publication: create dir: %w", err)
	}

	// Write artifacts in deterministic order so a partial failure is reproducible.
	paths := make([]string, 0, len(artifacts))
	for p := range artifacts {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, rel := range paths {
		dst := filepath.Join(dir, rel)
		if err := atomicfile.WriteFile(dst, artifacts[rel], 0o644); err != nil {
			return nil, false, fmt.Errorf("publication: write %s: %w", rel, err)
		}
	}

	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, false, fmt.Errorf("publication: encode manifest: %w", err)
	}
	if err := atomicfile.WriteFile(filepath.Join(dir, ManifestFilename), append(manifestBytes, '\n'), 0o644); err != nil {
		return nil, false, fmt.Errorf("publication: write manifest: %w", err)
	}
	return manifest, false, nil
}

// Load reads dir's publication manifest without verifying the artifacts against
// it. It returns (nil, nil) when dir holds no publication, so a caller can scan
// a tree for bundles without treating every ordinary directory as an error.
func Load(dir string) (*Manifest, error) {
	return readManifest(dir)
}

// Verify re-reads dir's manifest and confirms every entry still matches its
// recorded hash and size. A tampered or truncated publication fails.
func Verify(dir string) (*Manifest, error) {
	manifest, err := readManifest(dir)
	if err != nil {
		return nil, err
	}
	if manifest == nil {
		return nil, fmt.Errorf("publication: no %s in %q", ManifestFilename, dir)
	}
	for _, e := range manifest.Entries {
		data, err := os.ReadFile(filepath.Join(dir, e.Path))
		if err != nil {
			return nil, fmt.Errorf("publication: read %s: %w", e.Path, err)
		}
		if sum := hashBytes(data); sum != e.SHA256 {
			return nil, fmt.Errorf("publication: %s hash mismatch (want %s, got %s)", e.Path, e.SHA256, sum)
		}
		if int64(len(data)) != e.Size {
			return nil, fmt.Errorf("publication: %s size mismatch (want %d, got %d)", e.Path, e.Size, len(data))
		}
	}
	if manifest.Digest != manifestDigest(manifest.Entries) {
		return nil, fmt.Errorf("publication: manifest digest does not match its entries")
	}
	return manifest, nil
}

// ConflictError reports a divergent existing publication.
type ConflictError struct {
	Existing string
	Incoming string
}

func (e *ConflictError) Error() string {
	return fmt.Sprintf("publication conflict: existing digest %s differs from incoming %s (re-run with force to overwrite)", e.Existing, e.Incoming)
}

func buildManifest(artifacts map[string][]byte, root string) (*Manifest, error) {
	entries := make([]Entry, 0, len(artifacts))
	for rel, data := range artifacts {
		clean, err := safeRelPath(rel)
		if err != nil {
			return nil, err
		}
		entries = append(entries, Entry{Path: clean, SHA256: hashBytes(data), Size: int64(len(data))})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })

	// Reject duplicate paths that normalize to the same location.
	for i := 1; i < len(entries); i++ {
		if entries[i].Path == entries[i-1].Path {
			return nil, fmt.Errorf("publication: duplicate artifact path %q", entries[i].Path)
		}
	}

	return &Manifest{
		Version:   ManifestVersion,
		Digest:    manifestDigest(entries),
		Root:      strings.TrimSpace(root),
		Entries:   entries,
		CreatedAt: time.Now().UTC(),
	}, nil
}

// manifestDigest is the content address of a publication: a SHA-256 over the
// canonical, sorted "path\tsha256\tsize" lines of its entries.
func manifestDigest(entries []Entry) string {
	sorted := make([]Entry, len(entries))
	copy(sorted, entries)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Path < sorted[j].Path })

	h := sha256.New()
	for _, e := range sorted {
		fmt.Fprintf(h, "%s\t%s\t%d\n", e.Path, e.SHA256, e.Size)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func readManifest(dir string) (*Manifest, error) {
	data, err := os.ReadFile(filepath.Join(dir, ManifestFilename))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("publication: read manifest: %w", err)
	}
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("publication: parse manifest: %w", err)
	}
	return &m, nil
}

func hashBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// safeRelPath rejects absolute paths and parent-directory traversal.
func safeRelPath(p string) (string, error) {
	p = strings.TrimSpace(filepath.ToSlash(p))
	if p == "" {
		return "", fmt.Errorf("publication: empty artifact path")
	}
	if strings.HasPrefix(p, "/") || filepath.IsAbs(p) {
		return "", fmt.Errorf("publication: artifact path %q must be relative", p)
	}
	clean := filepath.ToSlash(filepath.Clean(p))
	if clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains(clean, "/../") {
		return "", fmt.Errorf("publication: artifact path %q escapes the destination", p)
	}
	return clean, nil
}
