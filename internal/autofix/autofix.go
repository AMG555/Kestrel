// Package autofix implements propose-only patching for a configured local
// source tree.
//
// A proposal starts from a caller-supplied unified diff. The diff is parsed
// strictly, paths are confined beneath the configured source root, and the
// patch is applied only to a disposable copy of the tree inside a
// toolsandbox working directory. Operator-configured, allowlisted test
// commands may then run in that copy with a scrubbed environment, a bounded
// timeout and bounded, redacted output. The configured source tree is never
// written to, and nothing is committed, pushed, merged or auto-applied.
//
// Everything here is deterministic and local only; results are proposals for
// human review. With the caller opting in, the app layer persists a proposal
// as a pending approval record.
package autofix

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"kestrel/internal/toolsandbox"
)

const (
	// MaxPatchBytesHard is the hard upper bound on a supplied unified diff.
	MaxPatchBytesHard = 1 << 20
	// DefaultMaxPatchBytes is the default diff size bound.
	DefaultMaxPatchBytes = 256 << 10
	// MaxFilesHard is the hard upper bound on files changed by one proposal.
	MaxFilesHard = 20
	// DefaultMaxFiles is the default file-count bound.
	DefaultMaxFiles = 5
	// MaxHunksPerFile bounds hunks in one file patch.
	MaxHunksPerFile = 100
	// MaxChangedLines bounds total added+removed lines in one patch.
	MaxChangedLines = 2000
	// MaxHunkLines bounds the lines declared by one hunk (context included).
	MaxHunkLines = 2000
	// MaxSourceFileBytes bounds a single file copied or patched.
	MaxSourceFileBytes = 4 << 20
	// MaxTreeBytes bounds the disposable tree copy.
	MaxTreeBytes = 64 << 20
	// MaxTreeFiles bounds the number of files copied into the disposable tree.
	MaxTreeFiles = 5000
	// MaxTestCommands bounds configured allowlisted test commands.
	MaxTestCommands = 10
	// MaxCommandOutputBytes bounds one test command's captured output.
	MaxCommandOutputBytes = 16 << 10
	// MaxCommandTimeoutSeconds is the hard cap on one test command.
	MaxCommandTimeoutSeconds = 300
	// DefaultCommandTimeoutSeconds is the default per-command timeout.
	DefaultCommandTimeoutSeconds = 60
	// MinCommandTimeoutSeconds is the configured minimum per-command timeout.
	MinCommandTimeoutSeconds = 1

	// maxPathBytes bounds a patch target path.
	maxPathBytes = 512
)

// Limits bounds one diff parse and application.
type Limits struct {
	MaxPatchBytes   int
	MaxFiles        int
	MaxHunksPerFile int
	MaxChangedLines int
	MaxHunkLines    int
	MaxFileBytes    int
}

// DefaultLimits returns the package default bounds.
func DefaultLimits() Limits {
	return Limits{
		MaxPatchBytes:   DefaultMaxPatchBytes,
		MaxFiles:        DefaultMaxFiles,
		MaxHunksPerFile: MaxHunksPerFile,
		MaxChangedLines: MaxChangedLines,
		MaxHunkLines:    MaxHunkLines,
		MaxFileBytes:    MaxSourceFileBytes,
	}
}

// NormalizeLimits fills zeros, clamps above hard caps and rejects invalid
// negative values.
func NormalizeLimits(l Limits) (Limits, error) {
	d := DefaultLimits()
	clamp := func(v, def, hard int) (int, error) {
		if v < 0 {
			return 0, fmt.Errorf("autofix: limits must not be negative")
		}
		if v == 0 {
			v = def
		}
		if v > hard {
			v = hard
		}
		return v, nil
	}
	var err error
	if l.MaxPatchBytes, err = clamp(l.MaxPatchBytes, d.MaxPatchBytes, MaxPatchBytesHard); err != nil {
		return l, err
	}
	if l.MaxFiles, err = clamp(l.MaxFiles, d.MaxFiles, MaxFilesHard); err != nil {
		return l, err
	}
	if l.MaxHunksPerFile, err = clamp(l.MaxHunksPerFile, d.MaxHunksPerFile, MaxHunksPerFile); err != nil {
		return l, err
	}
	if l.MaxChangedLines, err = clamp(l.MaxChangedLines, d.MaxChangedLines, MaxChangedLines); err != nil {
		return l, err
	}
	if l.MaxHunkLines, err = clamp(l.MaxHunkLines, d.MaxHunkLines, MaxHunkLines); err != nil {
		return l, err
	}
	if l.MaxFileBytes, err = clamp(l.MaxFileBytes, d.MaxFileBytes, MaxSourceFileBytes); err != nil {
		return l, err
	}
	return l, nil
}

// Options configure one proposal run.
type Options struct {
	Root           string
	Diff           string
	Title          string
	Summary        string
	TestCommands   []string // operator allowlist
	RequestedTests []string // caller selection; empty means all allowlisted commands
	CommandTimeout time.Duration
	Limits         Limits
}

// FileChange describes one file modified or created in the disposable copy.
type FileChange struct {
	Path         string `json:"path"`
	Action       string `json:"action"` // modify | create
	OldSHA256    string `json:"old_sha256,omitempty"`
	NewSHA256    string `json:"new_sha256"`
	AddedLines   int    `json:"added_lines"`
	RemovedLines int    `json:"removed_lines"`
}

// Stats summarizes the parsed patch.
type Stats struct {
	FilesChanged int `json:"files_changed"`
	FilesCreated int `json:"files_created"`
	AddedLines   int `json:"added_lines"`
	RemovedLines int `json:"removed_lines"`
}

// TestResult is one bounded, redacted allowlisted test execution.
type TestResult struct {
	Command         string `json:"command"`
	ExitCode        int    `json:"exit_code"`
	Passed          bool   `json:"passed"`
	TimedOut        bool   `json:"timed_out"`
	DurationMS      int64  `json:"duration_ms"`
	Output          string `json:"output"`
	OutputTruncated bool   `json:"output_truncated"`
}

// Verification reports what, if anything, was run in the disposable copy.
type Verification struct {
	Status             string       `json:"status"` // passed | failed | not_configured | not_run
	Ran                bool         `json:"ran"`
	CommandsConfigured int          `json:"commands_configured"`
	CommandsRun        int          `json:"commands_run"`
	SandboxLevel       string       `json:"sandbox_level"`
	Tests              []TestResult `json:"tests"`
}

// Result is a propose-only patch result. The configured source tree is never
// modified by Propose and nothing is committed, pushed or merged.
type Result struct {
	Diff              string       `json:"diff"`
	DiffTruncated     bool         `json:"diff_truncated"`
	Files             []FileChange `json:"files"`
	Stats             Stats        `json:"stats"`
	Verification      Verification `json:"verification"`
	ProposalOnly      bool         `json:"proposal_only"`
	SourceTreeMutated bool         `json:"source_tree_mutated"`
}

// ValidateRoot resolves and validates a configured source root. The root must
// be an existing directory, not a symlink and not the filesystem root, so a
// tool configuration can never become an unbounded whole-disk copy.
func ValidateRoot(root string) (string, error) {
	trimmed := strings.TrimSpace(root)
	if trimmed == "" {
		return "", fmt.Errorf("autofix root is empty")
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return "", fmt.Errorf("resolve autofix root: %w", err)
	}
	abs = filepath.Clean(abs)
	if isFilesystemRoot(abs) {
		return "", fmt.Errorf("autofix root must not be the filesystem root")
	}
	info, err := os.Lstat(abs)
	if err != nil {
		return "", fmt.Errorf("stat autofix root: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("autofix root is a symlink")
	}
	if !info.IsDir() {
		return "", fmt.Errorf("autofix root is not a directory")
	}
	return abs, nil
}

// isFilesystemRoot reports whether p is a filesystem root path.
func isFilesystemRoot(p string) bool {
	clean := filepath.Clean(p)
	if clean == string(os.PathSeparator) || clean == "." {
		return clean == string(os.PathSeparator)
	}
	return filepath.Dir(clean) == clean
}

// ValidateTestCommands validates the configured allowlist and returns a trimmed
// copy. Empty lists are permitted (verification is then not_configured).
func ValidateTestCommands(commands []string) ([]string, error) {
	if len(commands) > MaxTestCommands {
		return nil, fmt.Errorf("autofix: at most %d test_commands may be configured", MaxTestCommands)
	}
	out := make([]string, 0, len(commands))
	seen := make(map[string]bool, len(commands))
	for _, raw := range commands {
		cmd := strings.TrimSpace(raw)
		if cmd == "" {
			return nil, fmt.Errorf("autofix: test_commands entries must not be empty")
		}
		if len(cmd) > 512 {
			return nil, fmt.Errorf("autofix: test command exceeds 512 bytes")
		}
		if strings.ContainsAny(cmd, "\x00\r\n") {
			return nil, fmt.Errorf("autofix: test command must be a single line without control characters")
		}
		if seen[cmd] {
			continue
		}
		seen[cmd] = true
		out = append(out, cmd)
	}
	return out, nil
}

// Propose parses and applies diff to a disposable copy of the configured root,
// then runs the selected allowlisted test commands. It never writes to Root.
func Propose(ctx context.Context, opts Options) (Result, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	root, err := ValidateRoot(opts.Root)
	if err != nil {
		return Result{}, err
	}
	limits, err := NormalizeLimits(opts.Limits)
	if err != nil {
		return Result{}, err
	}
	if strings.TrimSpace(opts.Diff) == "" {
		return Result{}, fmt.Errorf("autofix: diff is required")
	}
	if len(opts.Diff) > limits.MaxPatchBytes {
		return Result{}, fmt.Errorf("autofix: diff exceeds %d bytes", limits.MaxPatchBytes)
	}
	allowed, err := ValidateTestCommands(opts.TestCommands)
	if err != nil {
		return Result{}, err
	}
	selected, err := selectTestCommands(allowed, opts.RequestedTests)
	if err != nil {
		return Result{}, err
	}
	timeout := opts.CommandTimeout
	if timeout <= 0 {
		timeout = time.Duration(DefaultCommandTimeoutSeconds) * time.Second
	}
	if timeout < 100*time.Millisecond {
		timeout = 100 * time.Millisecond
	}
	if timeout > time.Duration(MaxCommandTimeoutSeconds)*time.Second {
		timeout = time.Duration(MaxCommandTimeoutSeconds) * time.Second
	}

	patches, err := ParsePatch(opts.Diff, limits)
	if err != nil {
		return Result{}, err
	}

	// A disposable sandbox is used when toolsandbox is enabled, and a private
	// temporary directory otherwise. Either way it is removed before returning.
	runID, err := randomID()
	if err != nil {
		return Result{}, fmt.Errorf("autofix: generate run id: %w", err)
	}
	sb, err := toolsandbox.New("autofix-" + runID)
	if err != nil {
		return Result{}, err
	}
	workRoot := ""
	var cleanup func()
	if sb != nil && sb.Dir() != "" {
		workRoot = sb.Dir()
		cleanup = func() { _ = sb.Close() }
	} else {
		tmp, tmpErr := os.MkdirTemp("", "kestrel-autofix-")
		if tmpErr != nil {
			return Result{}, fmt.Errorf("autofix: create disposable directory: %w", tmpErr)
		}
		workRoot = tmp
		cleanup = func() { _ = os.RemoveAll(tmp) }
	}
	defer cleanup()

	workDir := filepath.Join(workRoot, "work")
	scratchDir := filepath.Join(workRoot, "scratch")
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		return Result{}, fmt.Errorf("autofix: create disposable work directory: %w", err)
	}
	if err := os.MkdirAll(scratchDir, 0o755); err != nil {
		return Result{}, fmt.Errorf("autofix: create disposable scratch directory: %w", err)
	}

	dstRoot, err := os.OpenRoot(workDir)
	if err != nil {
		return Result{}, fmt.Errorf("autofix: open disposable work directory: %w", err)
	}
	defer dstRoot.Close()

	if err := copyTree(root, dstRoot, limits); err != nil {
		return Result{}, err
	}

	changes := make([]FileChange, 0, len(patches))
	for _, fp := range patches {
		change, applyErr := applyFilePatch(dstRoot, fp, limits)
		if applyErr != nil {
			return Result{}, applyErr
		}
		changes = append(changes, change)
	}
	sort.Slice(changes, func(i, j int) bool { return changes[i].Path < changes[j].Path })

	stats := Stats{FilesChanged: len(changes)}
	for _, c := range changes {
		if c.Action == "create" {
			stats.FilesCreated++
		}
		stats.AddedLines += c.AddedLines
		stats.RemovedLines += c.RemovedLines
	}

	verification := Verification{
		Status:             "not_configured",
		CommandsConfigured: len(allowed),
		SandboxLevel:       string(toolsandbox.LevelNone),
		Tests:              []TestResult{},
	}
	if sb != nil && sb.Dir() != "" {
		verification.SandboxLevel = string(sb.Level())
	}
	if len(selected) > 0 {
		verification.Status = "passed"
		verification.Ran = true
		for _, command := range selected {
			res, runErr := runTestCommand(ctx, sb, workDir, scratchDir, command, timeout)
			if runErr != nil {
				return Result{}, runErr
			}
			verification.Tests = append(verification.Tests, res)
			verification.CommandsRun++
			if !res.Passed {
				verification.Status = "failed"
			}
		}
	}

	cleanDiff := RedactText(opts.Diff)
	diffTruncated := false
	if len(cleanDiff) > limits.MaxPatchBytes {
		cleanDiff = truncateUTF8(cleanDiff, limits.MaxPatchBytes)
		diffTruncated = true
	}
	return Result{
		Diff:              cleanDiff,
		DiffTruncated:     diffTruncated,
		Files:             changes,
		Stats:             stats,
		Verification:      verification,
		ProposalOnly:      true,
		SourceTreeMutated: false,
	}, nil
}

func selectTestCommands(allowed, requested []string) ([]string, error) {
	if len(requested) == 0 {
		return append([]string(nil), allowed...), nil
	}
	allowSet := make(map[string]bool, len(allowed))
	for _, c := range allowed {
		allowSet[c] = true
	}
	out := make([]string, 0, len(requested))
	seen := make(map[string]bool, len(requested))
	for _, raw := range requested {
		c := strings.TrimSpace(raw)
		if c == "" {
			return nil, fmt.Errorf("autofix: test command must not be empty")
		}
		if !allowSet[c] {
			return nil, fmt.Errorf("autofix: test command is not in the configured allowlist")
		}
		if seen[c] {
			continue
		}
		seen[c] = true
		out = append(out, c)
	}
	return out, nil
}

func copyTree(root string, dst *os.Root, limits Limits) error {
	files := 0
	var total int64
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return fmt.Errorf("autofix: walk source tree: %w", walkErr)
		}
		if p == root {
			return nil
		}
		relOS, err := filepath.Rel(root, p)
		if err != nil {
			return fmt.Errorf("autofix: resolve source path: %w", err)
		}
		rel := filepath.ToSlash(relOS)
		if d.Type()&os.ModeSymlink != 0 {
			// Never follow or copy symlinks.
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if excludedCopyDir(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if excludedFilePath(rel) {
			return nil
		}
		if _, err := parseRelativePath(rel); err != nil {
			return fmt.Errorf("autofix: source tree contains an unsafe path: %w", err)
		}
		info, err := d.Info()
		if err != nil {
			return fmt.Errorf("autofix: stat source file: %w", err)
		}
		if info.Size() > int64(limits.MaxFileBytes) {
			return fmt.Errorf("autofix: source file %q exceeds %d bytes", rel, limits.MaxFileBytes)
		}
		files++
		if files > MaxTreeFiles {
			return fmt.Errorf("autofix: source tree exceeds %d files", MaxTreeFiles)
		}
		src, err := os.Open(p)
		if err != nil {
			return fmt.Errorf("autofix: open source file %q: %w", rel, err)
		}
		data, readErr := readBounded(src, limits.MaxFileBytes)
		closeErr := src.Close()
		if readErr != nil {
			return fmt.Errorf("autofix: read source file %q: %w", rel, readErr)
		}
		if closeErr != nil {
			return fmt.Errorf("autofix: close source file %q: %w", rel, closeErr)
		}
		total += int64(len(data))
		if total > MaxTreeBytes {
			return fmt.Errorf("autofix: source tree exceeds %d bytes", MaxTreeBytes)
		}
		dir := path.Dir(rel)
		if dir != "." && dir != "" {
			if err := dst.MkdirAll(dir, 0o755); err != nil {
				return fmt.Errorf("autofix: create copy directory for %q: %w", rel, err)
			}
		}
		mode := info.Mode().Perm() & 0o755
		if mode == 0 {
			mode = 0o644
		}
		if err := dst.WriteFile(rel, data, mode); err != nil {
			return fmt.Errorf("autofix: copy source file %q: %w", rel, err)
		}
		return nil
	})
	return err
}

func readBounded(r *os.File, limit int) ([]byte, error) {
	data := make([]byte, 0, min(limit, 32<<10)+1)
	buf := make([]byte, 32<<10)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			data = append(data, buf[:n]...)
			if len(data) > limit {
				return nil, fmt.Errorf("file exceeds %d bytes", limit)
			}
		}
		if err != nil {
			if err == io.EOF {
				return data, nil
			}
			return nil, err
		}
	}
}

// IMPORTANT: helper maps for path exclusions.
var excludedCopyDirNames = map[string]bool{
	".git": true, ".hg": true, ".svn": true, ".idea": true, ".vscode": true,
	"node_modules": true, "vendor": true, "third_party": true,
	"dist": true, "build": true, "target": true, "coverage": true, "bin": true, "obj": true,
	".venv": true, "venv": true, "__pycache__": true,
	".next": true, ".nuxt": true, ".cache": true,
	".ssh": true, ".aws": true, ".gnupg": true, ".kube": true, ".azure": true, ".docker": true,
}

func excludedCopyDir(name string) bool {
	return excludedCopyDirNames[strings.ToLower(strings.TrimSpace(name))]
}

// parseRelativePath validates a patch-relative path and returns its canonical
// slash form. It rejects absolute paths, drive letters, backslashes, tilde
// paths, traversal, empty/dot segments and control characters.
func parseRelativePath(raw string) (string, error) {
	if raw == "" {
		return "", fmt.Errorf("empty path")
	}
	if len(raw) > maxPathBytes {
		return "", fmt.Errorf("path exceeds %d bytes", maxPathBytes)
	}
	for _, r := range raw {
		if r == '\\' {
			return "", fmt.Errorf("backslash paths are not allowed")
		}
		if unicode.IsControl(r) {
			return "", fmt.Errorf("path contains control characters")
		}
	}
	if !utf8.ValidString(raw) {
		return "", fmt.Errorf("path is not valid UTF-8")
	}
	if strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "~") {
		return "", fmt.Errorf("absolute or home-relative paths are not allowed")
	}
	if len(raw) >= 2 && raw[1] == ':' && ((raw[0] >= 'a' && raw[0] <= 'z') || (raw[0] >= 'A' && raw[0] <= 'Z')) {
		return "", fmt.Errorf("drive-letter paths are not allowed")
	}
	if strings.HasSuffix(raw, "/") {
		return "", fmt.Errorf("directory paths are not allowed")
	}
	clean := path.Clean(raw)
	if clean != raw || clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return "", fmt.Errorf("path is not canonical")
	}
	parts := strings.Split(clean, "/")
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return "", fmt.Errorf("path contains an empty or traversal segment")
		}
		if excludedCopyDir(part) {
			return "", fmt.Errorf("path is inside an excluded directory")
		}
	}
	if excludedFileName(path.Base(clean)) {
		return "", fmt.Errorf("path names an excluded credential/config file")
	}
	return clean, nil
}

func excludedFilePath(rel string) bool {
	if excludedFileName(path.Base(rel)) {
		return true
	}
	for _, part := range strings.Split(rel, "/") {
		if excludedCopyDir(part) {
			return true
		}
	}
	return false
}

func excludedFileName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" {
		return true
	}
	if lower == ".env" || strings.HasPrefix(lower, ".env.") {
		return true
	}
	switch lower {
	case "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
		".npmrc", ".netrc", ".pypirc", ".git-credentials":
		return true
	}
	if strings.HasSuffix(lower, ".pem") || strings.HasSuffix(lower, ".key") || strings.HasSuffix(lower, ".p12") || strings.HasSuffix(lower, ".pfx") {
		return true
	}
	return false
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func randomID() (string, error) {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
