package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"kestrel/internal/atomicfile"
	"kestrel/internal/clierr"
	"kestrel/internal/gitdiff"
	"kestrel/internal/toolguard"

	"gopkg.in/yaml.v3"
)

// diffScopeOptions carries the parsed `kestrel diff-scope` invocation.
type diffScopeOptions struct {
	Repo       string
	Base       string
	Head       string
	BaseURL    string
	WebRoot    string
	Extensions []string
	ScopeOut   string
	TargetName string
	JSON       bool
}

// diffScopeResult is the machine-readable output of `kestrel diff-scope`.
type diffScopeResult struct {
	Repo         string   `json:"repo"`
	Base         string   `json:"base"`
	Head         string   `json:"head"`
	BaseURL      string   `json:"base_url"`
	WebRoot      string   `json:"web_root,omitempty"`
	ChangedFiles int      `json:"changed_files"`
	Targets      int      `json:"targets"`
	URLs         []string `json:"urls"`
	ScopeFile    string   `json:"scope_file,omitempty"`
}

// runDiffScopeCommand turns a pull request's changed files into the set of
// served target URLs a CI run should scan, so a review scan is scoped to what
// the PR actually changed rather than re-scanning the whole application on
// every push. It is deliberately a pure resolver: it touches no network, opens
// no datastore and starts no scan. The URLs it prints can be piped straight
// into `kestrel preflight -preflight-target`, and with -diff-scope-scope-out it
// also writes the URLs as an engagement scope file usable as -scope-file, so the
// computed diff scope becomes the enforced scope rather than a suggestion.
func runDiffScopeCommand(out io.Writer, opts diffScopeOptions) error {
	base := strings.TrimSpace(opts.Base)
	if base == "" {
		return clierr.New(clierr.CodeUsage, "diff-scope requires -diff-scope-base (the ref to diff against, e.g. origin/main)")
	}
	if strings.TrimSpace(opts.BaseURL) == "" {
		return clierr.New(clierr.CodeUsage, "diff-scope requires -diff-scope-base-url (the absolute URL the served directory is reachable at)")
	}
	repo := strings.TrimSpace(opts.Repo)
	if repo == "" {
		repo = "."
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	files, err := gitdiff.ChangedFiles(ctx, repo, base, opts.Head)
	if err != nil {
		// A bad repo path or an unresolvable base ref is an operator input
		// error, so it carries the usage code and exit 2.
		return clierr.Wrap(clierr.CodeUsage, err)
	}
	targets, err := gitdiff.TargetURLs(files, gitdiff.Options{
		BaseURL:    opts.BaseURL,
		WebRoot:    opts.WebRoot,
		Extensions: opts.Extensions,
	})
	if err != nil {
		return clierr.Wrap(clierr.CodeUsage, err)
	}

	res := diffScopeResult{
		Repo:         repo,
		Base:         base,
		Head:         strings.TrimSpace(opts.Head),
		BaseURL:      opts.BaseURL,
		WebRoot:      strings.TrimSpace(opts.WebRoot),
		ChangedFiles: len(files),
		Targets:      len(targets),
		URLs:         targets,
	}

	if strings.TrimSpace(opts.ScopeOut) != "" {
		if err := writeDiffScopeFile(opts.ScopeOut, opts.TargetName, targets); err != nil {
			return clierr.Wrap(clierr.CodeUsage, err)
		}
		res.ScopeFile = opts.ScopeOut
	}

	if opts.JSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(res)
	}
	printDiffScopeText(out, res)
	return nil
}

// writeDiffScopeFile writes the resolved targets as an engagement scope file
// whose in-scope URLs are exactly the changed surface, mirroring the fail-closed
// defaults `kestrel init` writes. Passing the result as -scope-file then makes
// the diff scope the enforced egress scope.
func writeDiffScopeFile(path, targetName string, targets []string) error {
	name := strings.TrimSpace(targetName)
	if name == "" {
		name = "PR diff scope"
	}
	failClosed := true
	blockIMDS := true
	allowLocal := false
	urls := targets
	if urls == nil {
		urls = []string{}
	}
	scopeCfg := toolguard.ScopeConfigFile{
		Version:    1,
		TargetName: name,
		InScope: toolguard.ScopeRuleGroup{
			CIDRs:   []string{},
			Domains: []string{},
			URLs:    urls,
		},
		OutOfScope: toolguard.ScopeRuleGroup{
			CIDRs: []string{"169.254.169.254/32"},
		},
		Options: toolguard.ScopeOptions{
			FailClosed:         &failClosed,
			BlockCloudMetadata: &blockIMDS,
			AllowLocalhost:     &allowLocal,
		},
	}
	data, err := yaml.Marshal(&scopeCfg)
	if err != nil {
		return fmt.Errorf("failed to marshal diff scope: %w", err)
	}
	if err := atomicfile.WriteFile(path, data, 0o644); err != nil {
		return fmt.Errorf("failed to write diff scope file %s: %w", path, err)
	}
	return nil
}

func printDiffScopeText(out io.Writer, res diffScopeResult) {
	fmt.Fprintf(out, "# diff scope: %d changed target(s) from %d changed file(s)\n", res.Targets, res.ChangedFiles)
	if res.ScopeFile != "" {
		fmt.Fprintf(out, "# scope file: %s\n", res.ScopeFile)
	}
	if res.Targets == 0 {
		fmt.Fprintln(out, "# nothing changed under the served root; no targets to scan")
		return
	}
	for _, u := range res.URLs {
		fmt.Fprintln(out, u)
	}
}
