// Package gitdiff turns a pull request's changed files into scan targets.
//
// A full scan of a large web application on every pull request is slow and, for
// a review, mostly noise: the interesting surface is what the PR changed. This
// package computes the changed files between a base ref and a head ref in a git
// work tree and maps the ones under a served directory to absolute URLs under a
// base URL, so a CI run can scope itself to the changed surface.
//
// It never touches the network and never writes: it shells out to git for the
// file list and is a pure function of that list afterwards. Every failure is
// explicit — a missing repository, an unresolvable base ref or an invalid base
// URL is an error, never an empty scope silently mistaken for "nothing to
// test", because that is the failure mode this exists to prevent.
package gitdiff

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// Options describes how changed files become targets.
type Options struct {
	// Repo is the path to the git work tree. Required.
	Repo string
	// Base is the ref to diff against (a PR base branch or commit). Required.
	Base string
	// Head is the ref to diff to. Empty means HEAD.
	Head string
	// BaseURL is the absolute URL the served directory is reachable at, for
	// example https://staging.example.com or https://example.com/app. Required
	// to map files to targets.
	BaseURL string
	// WebRoot is the repo-relative directory that BaseURL serves ("public",
	// "src/site", ...). Empty means the repository root.
	WebRoot string
	// Extensions optionally restricts the mapping to these file extensions
	// (with or without a leading dot). Empty means every changed file.
	Extensions []string
}

// ChangedFiles returns the repo-relative paths changed between base and head
// (added, copied, modified or renamed), sorted and de-duplicated. It requires
// full git history: a shallow checkout cannot resolve the base ref and fails
// with a clear error instead of reporting a smaller change set.
func ChangedFiles(ctx context.Context, repo, base, head string) ([]string, error) {
	repo = strings.TrimSpace(repo)
	if repo == "" {
		return nil, errors.New("a git repository path is required")
	}
	if st, err := os.Stat(repo); err != nil || !st.IsDir() {
		return nil, fmt.Errorf("git repository path %q is not a directory", repo)
	}
	base = strings.TrimSpace(base)
	if base == "" {
		return nil, errors.New("a diff base ref is required")
	}
	head = strings.TrimSpace(head)
	if head == "" {
		head = "HEAD"
	}

	if _, err := git(ctx, repo, "rev-parse", "--is-inside-work-tree"); err != nil {
		return nil, fmt.Errorf("%q is not a git work tree: %w", repo, err)
	}
	if _, err := git(ctx, repo, "rev-parse", "--verify", "--quiet", base+"^{commit}"); err != nil {
		return nil, fmt.Errorf("diff base ref %q cannot be resolved (a shallow checkout needs full git history): %w", base, err)
	}

	out, err := git(ctx, repo, "diff", "--name-only", "--diff-filter=ACMR", "--no-renames", base+"..."+head)
	if err != nil {
		return nil, fmt.Errorf("git diff %s...%s failed: %w", base, head, err)
	}

	seen := make(map[string]struct{})
	var files []string
	for _, line := range strings.Split(out, "\n") {
		p := strings.TrimSpace(line)
		if p == "" {
			continue
		}
		p = path.Clean(filepath.ToSlash(p))
		if p == "." || p == ".." || strings.HasPrefix(p, "../") || path.IsAbs(p) {
			continue
		}
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		files = append(files, p)
	}
	sort.Strings(files)
	return files, nil
}

// TargetURLs maps changed repo-relative files to absolute URLs under
// opts.BaseURL. Files outside opts.WebRoot or with a non-matching extension are
// skipped; the result is sorted and de-duplicated. An invalid (non-absolute)
// BaseURL is an error, never an empty result: silently producing no targets
// would look like "nothing changed".
func TargetURLs(files []string, opts Options) ([]string, error) {
	base := strings.TrimSpace(opts.BaseURL)
	if base == "" {
		return nil, errors.New("a base URL is required to map changed files to targets")
	}
	u, err := url.Parse(base)
	if err != nil {
		return nil, fmt.Errorf("base URL %q is not valid: %w", base, err)
	}
	if u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("base URL %q must be absolute (scheme and host)", base)
	}

	root := normalizeWebRoot(opts.WebRoot)
	exts := normalizeExtensions(opts.Extensions)

	seen := make(map[string]struct{})
	var targets []string
	for _, f := range files {
		rel, ok := relativeTo(f, root)
		if !ok {
			continue
		}
		if len(exts) > 0 && !exts[strings.ToLower(filepath.Ext(rel))] {
			continue
		}
		tu := *u
		tu.Path = strings.TrimRight(u.Path, "/") + "/" + rel
		target := tu.String()
		if _, dup := seen[target]; dup {
			continue
		}
		seen[target] = struct{}{}
		targets = append(targets, target)
	}
	sort.Strings(targets)
	return targets, nil
}

// relativeTo strips the served root from a repo-relative file, rejecting files
// outside it and path-escape attempts.
func relativeTo(file, root string) (string, bool) {
	p := path.Clean(filepath.ToSlash(strings.TrimSpace(file)))
	if p == "." || p == "" || path.IsAbs(p) || p == ".." || strings.HasPrefix(p, "../") {
		return "", false
	}
	if root == "" {
		return p, true
	}
	if p == root {
		return "", false
	}
	if !strings.HasPrefix(p, root+"/") {
		return "", false
	}
	rel := strings.TrimPrefix(p, root+"/")
	if rel == "" || rel == "." || strings.HasPrefix(rel, "../") {
		return "", false
	}
	return rel, true
}

func normalizeWebRoot(root string) string {
	root = strings.Trim(strings.TrimSpace(root), "/")
	if root == "" {
		return ""
	}
	cleaned := path.Clean(filepath.ToSlash(root))
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return ""
	}
	return strings.Trim(cleaned, "/")
}

func normalizeExtensions(exts []string) map[string]bool {
	if len(exts) == 0 {
		return nil
	}
	out := make(map[string]bool, len(exts))
	for _, e := range exts {
		e = strings.ToLower(strings.TrimSpace(e))
		if e == "" {
			continue
		}
		if !strings.HasPrefix(e, ".") {
			e = "." + e
		}
		out[e] = true
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// git runs a git subcommand in repo and returns its trimmed stdout. The error
// carries git's stderr so a failure is diagnosable.
func git(ctx context.Context, repo string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", append([]string{"-C", repo}, args...)...)
	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return "", errors.New(msg)
	}
	return strings.TrimSpace(stdout.String()), nil
}
