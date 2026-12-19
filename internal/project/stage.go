package project

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"kestrel/internal/pathguard"
)

// DefaultMaxStagedFileBytes caps a single staged file. It is generous enough for
// a real wordlist or an API specification, and small enough that a mistaken
// multi-gigabyte path cannot fill the disk before anyone notices.
const DefaultMaxStagedFileBytes int64 = 256 << 20 // 256 MiB

// stagedDirName is the reserved subdirectory that holds the staging manifest.
// It sits inside the workspace so an agent can be told about operator-supplied
// material by reading the workspace, and a reviewer can see exactly what was
// handed over and when.
const stagedDirName = ".kestrel"

// stagedManifestName is the append-only provenance log for staged files.
const stagedManifestName = "staged.jsonl"

// StagedFile is the provenance record for one file handed to the agent. It is
// what makes staging auditable: the source, where it landed, and the SHA-256 of
// the exact bytes, so a delivered artifact can be correlated with the input an
// operator supplied rather than merely asserted.
type StagedFile struct {
	Source      string    `json:"source"`
	Destination string    `json:"destination"` // absolute path inside the workspace
	Relative    string    `json:"relative"`    // slash-separated path under the workspace root
	Name        string    `json:"name"`        // slash-separated destination name
	Size        int64     `json:"size"`
	SHA256      string    `json:"sha256"`
	StagedAt    time.Time `json:"staged_at"`
}

// StageOptions controls a single StageFile call.
type StageOptions struct {
	// Name is the destination name (a relative path under the workspace root,
	// using `/` or the OS separator). Empty uses the source's base name.
	Name string
	// MaxBytes caps the staged size; 0 uses DefaultMaxStagedFileBytes.
	MaxBytes int64
	// DeniedPaths is the credential deny list (pathguard patterns) checked
	// against the resolved destination. nil uses pathguard.DefaultDeniedPaths;
	// a non-nil empty slice disables the check.
	DeniedPaths []string
	// Force overwrites an existing destination file. Without it, staging onto an
	// existing file is refused rather than silently replaced.
	Force bool
	// Now is injectable so tests are deterministic; nil uses time.Now.
	Now func() time.Time
}

// StageFile copies src into workspaceRoot and returns its provenance. It is the
// safe way to hand an agent a wordlist or a specification: the destination is
// confined to the workspace (no absolute path, no `..` escape), no path
// component from the root to the destination may be a symlink (so a planted
// link cannot redirect the write outside the workspace), the resolved
// destination may not be a denied credential path, and the copy is written to a
// temporary file and renamed into place so a crash never leaves a half-written
// input the agent might read.
func StageFile(src, workspaceRoot string, opts StageOptions) (StagedFile, error) {
	srcPath := strings.TrimSpace(src)
	if srcPath == "" {
		return StagedFile{}, fmt.Errorf("stage: empty source path")
	}
	root := strings.TrimSpace(workspaceRoot)
	if root == "" {
		return StagedFile{}, fmt.Errorf("stage: empty workspace root")
	}

	rootAbs, err := EnsureWorkspace(root)
	if err != nil {
		return StagedFile{}, err
	}

	info, err := os.Stat(srcPath)
	if err != nil {
		return StagedFile{}, fmt.Errorf("stage: source: %w", err)
	}
	if !info.Mode().IsRegular() {
		return StagedFile{}, fmt.Errorf("stage: source %q is not a regular file", srcPath)
	}

	maxBytes := opts.MaxBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxStagedFileBytes
	}
	if info.Size() > maxBytes {
		return StagedFile{}, fmt.Errorf("stage: source %q is %d bytes, over the %d-byte staging cap", srcPath, info.Size(), maxBytes)
	}

	name := strings.TrimSpace(opts.Name)
	if name == "" {
		name = filepath.Base(srcPath)
	}
	destAbs, destRel, err := resolveStagedDestination(rootAbs, name)
	if err != nil {
		return StagedFile{}, err
	}

	policy, err := stageDenyPolicy(opts.DeniedPaths)
	if err != nil {
		return StagedFile{}, err
	}
	if rule, denied := policy.Denied(destAbs); denied {
		return StagedFile{}, fmt.Errorf("stage: destination %q matches denied credential path %q", destRel, rule)
	}

	if err := ensureNoSymlinkComponent(rootAbs, destAbs); err != nil {
		return StagedFile{}, err
	}

	if fi, statErr := os.Lstat(destAbs); statErr == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return StagedFile{}, fmt.Errorf("stage: destination %q is a symlink; refusing to follow it", destRel)
		}
		if !opts.Force {
			return StagedFile{}, fmt.Errorf("stage: destination %q already exists (use force to overwrite)", destRel)
		}
	} else if !os.IsNotExist(statErr) {
		return StagedFile{}, fmt.Errorf("stage: destination stat: %w", statErr)
	}

	if err := os.MkdirAll(filepath.Dir(destAbs), 0o755); err != nil {
		return StagedFile{}, fmt.Errorf("stage: mkdir: %w", err)
	}

	size, digest, err := copyStagedFile(srcPath, destAbs)
	if err != nil {
		return StagedFile{}, err
	}

	now := time.Now
	if opts.Now != nil {
		now = opts.Now
	}
	staged := StagedFile{
		Source:      srcPath,
		Destination: destAbs,
		Relative:    filepath.ToSlash(destRel),
		Name:        filepath.ToSlash(name),
		Size:        size,
		SHA256:      digest,
		StagedAt:    now().UTC(),
	}
	if err := AppendStagedManifest(rootAbs, staged); err != nil {
		return StagedFile{}, err
	}
	return staged, nil
}

// WorkspaceReadOptions controls a bounded, confined read from a session
// workspace.
type WorkspaceReadOptions struct {
	// MaxBytes caps the file size. Values <= 0 use DefaultMaxWorkspaceReadBytes.
	MaxBytes int64
	// DeniedPaths is the credential deny list (pathguard patterns) checked
	// against the resolved path. nil uses pathguard.DefaultDeniedPaths; a
	// non-nil empty slice disables the check.
	DeniedPaths []string
}

// WorkspaceInput is a file read from a session workspace under the same
// confinement and symlink guards as staging.
type WorkspaceInput struct {
	Relative    string
	Destination string
	Size        int64
	SHA256      string
	Data        []byte
}

// DefaultMaxWorkspaceReadBytes caps a bounded workspace input read. Callers
// with a feature-specific cap should pass a smaller MaxBytes.
const DefaultMaxWorkspaceReadBytes int64 = 4 << 20 // 4 MiB

// ReadWorkspaceFile reads a regular file from workspaceRoot using a relative
// name. It refuses absolute paths, `..` escapes, symlinked path components,
// credential paths matched by the deny list, and files over MaxBytes. It is
// the read-side counterpart of StageFile for tools that parse operator-supplied
// inputs such as an API specification.
func ReadWorkspaceFile(workspaceRoot, name string, opts WorkspaceReadOptions) (WorkspaceInput, error) {
	root := strings.TrimSpace(workspaceRoot)
	if root == "" {
		return WorkspaceInput{}, fmt.Errorf("workspace: empty workspace root")
	}
	rootAbs, err := EnsureWorkspace(root)
	if err != nil {
		return WorkspaceInput{}, err
	}
	destAbs, rel, err := resolveStagedDestination(rootAbs, name)
	if err != nil {
		return WorkspaceInput{}, err
	}
	if err := ensureNoSymlinkComponent(rootAbs, destAbs); err != nil {
		return WorkspaceInput{}, err
	}
	policy, err := stageDenyPolicy(opts.DeniedPaths)
	if err != nil {
		return WorkspaceInput{}, err
	}
	if rule, denied := policy.Denied(destAbs); denied {
		return WorkspaceInput{}, fmt.Errorf("workspace: path %q matches denied credential path %q", filepath.ToSlash(rel), rule)
	}

	maxBytes := opts.MaxBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxWorkspaceReadBytes
	}
	linfo, err := os.Lstat(destAbs)
	if err != nil {
		return WorkspaceInput{}, fmt.Errorf("workspace: stat %q: %w", filepath.ToSlash(rel), err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return WorkspaceInput{}, fmt.Errorf("workspace: %q is a symlink; refusing to follow it", filepath.ToSlash(rel))
	}
	if !linfo.Mode().IsRegular() {
		return WorkspaceInput{}, fmt.Errorf("workspace: %q is not a regular file", filepath.ToSlash(rel))
	}
	if linfo.Size() > maxBytes {
		return WorkspaceInput{}, fmt.Errorf("workspace: %q is %d bytes, over the %d-byte read cap", filepath.ToSlash(rel), linfo.Size(), maxBytes)
	}

	f, err := os.Open(destAbs)
	if err != nil {
		return WorkspaceInput{}, fmt.Errorf("workspace: open %q: %w", filepath.ToSlash(rel), err)
	}
	defer f.Close()
	finfo, err := f.Stat()
	if err != nil {
		return WorkspaceInput{}, fmt.Errorf("workspace: fstat %q: %w", filepath.ToSlash(rel), err)
	}
	if !finfo.Mode().IsRegular() || !os.SameFile(linfo, finfo) {
		return WorkspaceInput{}, fmt.Errorf("workspace: %q changed while being read", filepath.ToSlash(rel))
	}
	if finfo.Size() > maxBytes {
		return WorkspaceInput{}, fmt.Errorf("workspace: %q is %d bytes, over the %d-byte read cap", filepath.ToSlash(rel), finfo.Size(), maxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return WorkspaceInput{}, fmt.Errorf("workspace: read %q: %w", filepath.ToSlash(rel), err)
	}
	if int64(len(data)) > maxBytes {
		return WorkspaceInput{}, fmt.Errorf("workspace: %q exceeds the %d-byte read cap", filepath.ToSlash(rel), maxBytes)
	}
	sum := sha256.Sum256(data)
	return WorkspaceInput{
		Relative:    filepath.ToSlash(rel),
		Destination: destAbs,
		Size:        int64(len(data)),
		SHA256:      hex.EncodeToString(sum[:]),
		Data:        data,
	}, nil
}

// resolveStagedDestination confines name under root, rejecting absolute paths
// and any `..` escape. It returns the absolute destination and its path
// relative to the root.
func resolveStagedDestination(rootAbs, name string) (destAbs, rel string, err error) {
	cleaned := filepath.Clean(filepath.FromSlash(strings.TrimSpace(name)))
	if cleaned == "." || cleaned == string(filepath.Separator) {
		return "", "", fmt.Errorf("stage: invalid destination name %q", name)
	}
	if filepath.IsAbs(cleaned) {
		return "", "", fmt.Errorf("stage: destination name %q must be relative", name)
	}
	if cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(filepath.Separator)) {
		return "", "", fmt.Errorf("stage: destination name %q escapes the workspace", name)
	}
	destAbs = filepath.Join(rootAbs, cleaned)
	if destAbs != rootAbs && !strings.HasPrefix(destAbs, rootAbs+string(filepath.Separator)) {
		return "", "", fmt.Errorf("stage: destination name %q escapes the workspace", name)
	}
	rel, err = filepath.Rel(rootAbs, destAbs)
	if err != nil {
		return "", "", fmt.Errorf("stage: destination rel: %w", err)
	}
	return destAbs, rel, nil
}

// ensureNoSymlinkComponent refuses if any existing path component from root to
// dest is a symlink. A symlink anywhere on the path could point the write
// outside the workspace even though the textual path stays inside it.
func ensureNoSymlinkComponent(rootAbs, destAbs string) error {
	rel, err := filepath.Rel(rootAbs, destAbs)
	if err != nil {
		return fmt.Errorf("stage: rel: %w", err)
	}
	cur := rootAbs
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return fmt.Errorf("stage: lstat %q: %w", cur, err)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("stage: refusing to stage through symlink %q", cur)
		}
	}
	return nil
}

// stageDenyPolicy compiles the credential deny list. A nil list means the
// default credential set; an explicit empty list disables the check.
func stageDenyPolicy(patterns []string) (*pathguard.Policy, error) {
	if patterns == nil {
		patterns = pathguard.DefaultDeniedPaths
	}
	policy, err := pathguard.New(patterns)
	if err != nil {
		return nil, fmt.Errorf("stage: deny list: %w", err)
	}
	return policy, nil
}

// copyStagedFile streams src into a temporary file beside dest, then renames it
// into place, returning the byte count and SHA-256 of what was written.
func copyStagedFile(srcPath, destAbs string) (n int64, sum string, err error) {
	src, err := os.Open(srcPath)
	if err != nil {
		return 0, "", fmt.Errorf("stage: open source: %w", err)
	}
	defer src.Close()

	tmp, err := os.CreateTemp(filepath.Dir(destAbs), "."+filepath.Base(destAbs)+".staging-*")
	if err != nil {
		return 0, "", fmt.Errorf("stage: temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()

	hasher := sha256.New()
	size, err := io.Copy(io.MultiWriter(tmp, hasher), src)
	if err != nil {
		return 0, "", fmt.Errorf("stage: copy: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return 0, "", fmt.Errorf("stage: sync: %w", err)
	}
	if err := tmp.Chmod(0o644); err != nil {
		return 0, "", fmt.Errorf("stage: chmod: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return 0, "", fmt.Errorf("stage: close: %w", err)
	}
	if err := os.Rename(tmpName, destAbs); err != nil {
		return 0, "", fmt.Errorf("stage: rename: %w", err)
	}
	cleanup = false
	return size, hex.EncodeToString(hasher.Sum(nil)), nil
}

// StagedManifestPath returns the append-only staging manifest for a workspace.
func StagedManifestPath(workspaceRoot string) (string, error) {
	rootAbs, err := EnsureWorkspace(workspaceRoot)
	if err != nil {
		return "", err
	}
	return filepath.Join(rootAbs, stagedDirName, stagedManifestName), nil
}

// AppendStagedManifest records a staged file in the workspace manifest. The
// manifest is append-only so a history of staged inputs survives; it is not the
// audit chain, only a local, human-readable provenance aid.
func AppendStagedManifest(workspaceRoot string, staged StagedFile) error {
	path, err := StagedManifestPath(workspaceRoot)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("stage: manifest mkdir: %w", err)
	}
	line, err := json.Marshal(staged)
	if err != nil {
		return fmt.Errorf("stage: manifest encode: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return fmt.Errorf("stage: manifest open: %w", err)
	}
	defer f.Close()
	if _, err := f.Write(append(line, '\n')); err != nil {
		return fmt.Errorf("stage: manifest write: %w", err)
	}
	return nil
}

// ReadStagedManifest returns the staged-file records for a workspace. A missing
// manifest is not an error (nothing has been staged yet).
func ReadStagedManifest(workspaceRoot string) ([]StagedFile, error) {
	path, err := StagedManifestPath(workspaceRoot)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("stage: manifest open: %w", err)
	}
	defer f.Close()

	var out []StagedFile
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for scanner.Scan() {
		raw := strings.TrimSpace(scanner.Text())
		if raw == "" {
			continue
		}
		var entry StagedFile
		if err := json.Unmarshal([]byte(raw), &entry); err != nil {
			return nil, fmt.Errorf("stage: manifest line %d: %w", len(out)+1, err)
		}
		out = append(out, entry)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("stage: manifest read: %w", err)
	}
	return out, nil
}
