package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"kestrel/internal/clierr"
	"kestrel/internal/runbrowser"
)

// runsCommandOptions carries the parsed `kestrel runs` invocation.
type runsCommandOptions struct {
	Action string
	Dir    string
	Out    string
	JSON   bool
}

// runRunsCommand dispatches the `runs` sub-actions. It is the read-off-disk
// counterpart to the running server: `list` discovers exported run bundles under
// a directory, re-verifies each against its own manifest, and summarizes the
// completeness and evidence signals the bundle carries; `html` renders the same
// view as one self-contained page. Nothing here opens the datastore or the
// network, so a headless CI job can inspect what a run exported without the
// server that produced it.
func runRunsCommand(out io.Writer, opts runsCommandOptions) error {
	action := strings.ToLower(strings.TrimSpace(opts.Action))
	if action == "" {
		action = "list"
	}
	dir := strings.TrimSpace(opts.Dir)
	if dir == "" {
		dir = "."
	}
	switch action {
	case "list", "ls":
		return runRunsList(out, dir, opts.JSON)
	case "html", "browse", "web":
		return runRunsHTML(out, dir, opts.Out)
	default:
		return clierr.New(clierr.CodeUsage, fmt.Sprintf("unknown runs action %q (want: list, html)", opts.Action))
	}
}

func runRunsList(out io.Writer, dir string, asJSON bool) error {
	runs, err := runbrowser.Discover(dir)
	if err != nil {
		return clierr.Wrap(clierr.CodeUsage, err)
	}
	if asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if runs == nil {
			runs = []runbrowser.Run{}
		}
		return enc.Encode(runs)
	}
	if len(runs) == 0 {
		fmt.Fprintf(out, "No exported run bundles found under %s.\n", dir)
		return nil
	}
	fmt.Fprintf(out, "%d run bundle(s) under %s:\n", len(runs), dir)
	for _, r := range runs {
		fmt.Fprintf(out, "  [%s] %s\n", runStatus(r), r.Dir)
		fmt.Fprintf(out, "    %s\n", runDetail(r))
	}
	return nil
}

func runRunsHTML(out io.Writer, dir, outPath string) error {
	runs, err := runbrowser.Discover(dir)
	if err != nil {
		return clierr.Wrap(clierr.CodeUsage, err)
	}
	page, err := runbrowser.RenderHTML(runs)
	if err != nil {
		return clierr.Wrap(clierr.CodeConfig, err)
	}
	dest := strings.TrimSpace(outPath)
	if dest == "" || dest == "-" {
		_, werr := out.Write(page)
		return werr
	}
	if err := os.WriteFile(dest, page, 0o644); err != nil {
		return clierr.Wrap(clierr.CodeConfig, err)
	}
	fmt.Fprintf(out, "Wrote run browser for %d bundle(s) to %s.\n", len(runs), dest)
	return nil
}

// runStatus is the single-word verdict shown for a bundle in the listing: a
// bundle that no longer verifies (or whose manifest cannot be read) is called
// out rather than folded into the rest.
func runStatus(r runbrowser.Run) string {
	switch {
	case r.LoadError != "":
		return "unreadable"
	case r.VerifyError != "":
		return "tampered"
	case r.Verified:
		return "ok"
	default:
		return "unknown"
	}
}

// runDetail renders one bundle's signal line for the plain-text listing.
func runDetail(r runbrowser.Run) string {
	parts := make([]string, 0, 6)
	if r.Project != "" {
		parts = append(parts, "project="+r.Project)
	}
	if !r.CreatedAt.IsZero() {
		parts = append(parts, "created="+r.CreatedAt.UTC().Format("2006-01-02T15:04:05Z"))
	}
	parts = append(parts, fmt.Sprintf("files=%d", r.Artifacts))
	switch {
	case r.Complete == nil:
		parts = append(parts, "assessment=unknown")
	case *r.Complete:
		parts = append(parts, "assessment=complete")
	default:
		detail := "assessment=incomplete"
		if len(r.Reasons) > 0 {
			detail += " (" + strings.Join(r.Reasons, ", ") + ")"
		}
		parts = append(parts, detail)
	}
	if r.Findings != nil {
		f := fmt.Sprintf("findings=%d", *r.Findings)
		if r.FindingsUnrated != nil && *r.FindingsUnrated > 0 {
			f += fmt.Sprintf(" (%d unrated)", *r.FindingsUnrated)
		}
		parts = append(parts, f)
	}
	if r.Checkpoint > 0 {
		parts = append(parts, fmt.Sprintf("checkpoint=%d", r.Checkpoint))
	}
	return strings.Join(parts, "  ")
}
