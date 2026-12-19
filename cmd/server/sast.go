package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"kestrel/internal/clierr"
	"kestrel/internal/sast"
)

// sastCommandOptions carries the parsed `kestrel sast` invocation.
type sastCommandOptions struct {
	Path        string
	Stdin       bool
	Name        string
	MaxFindings int
	JSON        bool
}

type sastCommandResult struct {
	Provenance         string             `json:"provenance"`
	MachineObserved    bool               `json:"machine_observed"`
	NetworkRequestMade bool               `json:"network_request_made"`
	RepositoryAccessed bool               `json:"repository_accessed"`
	CodeExecuted       bool               `json:"code_executed"`
	FilesystemWritten  bool               `json:"filesystem_written"`
	Input              string             `json:"input"`
	Path               string             `json:"path,omitempty"`
	Summary            sast.Summary       `json:"summary"`
	Files              []sast.FileSummary `json:"files"`
	Leads              []sast.Finding     `json:"leads"`
	RuleCatalog        []sast.RuleInfo    `json:"rule_catalog"`
	SkippedFiles       []sast.SkippedFile `json:"skipped_files"`
	Truncated          bool               `json:"truncated"`
	FilesTruncated     bool               `json:"files_truncated,omitempty"`
	Notes              []string           `json:"notes"`
}

// runSASTCommand is the `kestrel sast` entry point: a deterministic, local-only
// static scan of a file, directory tree or one source file on stdin. It opens
// no datastore, makes no network request and executes no code; the output is
// review leads, never findings or coverage.
func runSASTCommand(out io.Writer, in io.Reader, opts sastCommandOptions) error {
	maxFindings := opts.MaxFindings
	if maxFindings == 0 {
		maxFindings = 200
	}
	if maxFindings < 1 || maxFindings > sast.MaxFindings {
		return clierr.New(clierr.CodeUsage, fmt.Sprintf("-sast-max-findings must be between 1 and %d", sast.MaxFindings))
	}

	pathArg := strings.TrimSpace(opts.Path)
	if strings.ContainsFunc(pathArg, unicode.IsControl) {
		return clierr.New(clierr.CodeUsage, "scan path must not contain control characters")
	}
	useStdin := opts.Stdin || pathArg == "-"
	if useStdin && pathArg != "" && pathArg != "-" {
		return clierr.New(clierr.CodeUsage, "use either a path or -sast-stdin, not both")
	}

	var (
		result     sast.Result
		err        error
		provenance string
		inputKind  string
		display    string
		accessed   bool
	)
	scanOpts := sast.Options{MaxFindings: maxFindings}

	if useStdin {
		name := strings.TrimSpace(opts.Name)
		if name == "" {
			return clierr.New(clierr.CodeUsage, "reading stdin requires -sast-name (a file name such as app.py, used to select the language)")
		}
		if len(name) > 256 || strings.ContainsFunc(name, unicode.IsControl) || filepath.Base(name) != name || name == "." || name == ".." {
			return clierr.New(clierr.CodeUsage, "-sast-name must be a plain file name without path separators")
		}
		if in == nil {
			return clierr.New(clierr.CodeUsage, "stdin is unavailable")
		}
		data, readErr := io.ReadAll(io.LimitReader(in, sast.MaxFileBytes+1))
		if readErr != nil {
			return clierr.Wrap(clierr.CodeRuntime, fmt.Errorf("read stdin: %w", readErr))
		}
		if len(data) > sast.MaxFileBytes {
			return clierr.New(clierr.CodeUsage, fmt.Sprintf("stdin exceeds %d bytes; pipe a smaller file or scan a path", sast.MaxFileBytes))
		}
		result = sast.Analyze(sast.Input{Files: []sast.File{{Path: name, Content: string(data)}}})
		if result.Summary.SkipReasons[sast.SkipUnsupported] > 0 {
			return clierr.New(clierr.CodeUsage, fmt.Sprintf("-sast-name %q has an unsupported source type; pass a supported file name such as app.py or main.go", name))
		}
		provenance = "stdin_single_file"
		inputKind = "stdin"
		display = name
		accessed = false
	} else {
		if pathArg == "" {
			return clierr.New(clierr.CodeUsage, "sast requires a file or directory path (or -sast-stdin with -sast-name)")
		}
		info, statErr := os.Lstat(pathArg)
		if statErr != nil {
			return clierr.Wrap(clierr.CodeUsage, fmt.Errorf("stat scan path: %w", statErr))
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return clierr.New(clierr.CodeUsage, "scan path must not be a symlink")
		}
		if info.IsDir() {
			root, rootErr := sast.ValidateRoot(pathArg)
			if rootErr != nil {
				return clierr.Wrap(clierr.CodeUsage, rootErr)
			}
			result, err = sast.ScanUnder(root, "", scanOpts)
			display = filepath.ToSlash(filepath.Clean(pathArg))
		} else {
			if !info.Mode().IsRegular() {
				return clierr.New(clierr.CodeUsage, "scan path must be a regular file or directory")
			}
			result, err = sast.ScanPath(pathArg, scanOpts)
			display = filepath.Base(filepath.Clean(pathArg))
		}
		if err != nil {
			return clierr.Wrap(clierr.CodeUsage, err)
		}
		provenance = "local_filesystem_scan"
		inputKind = "path"
		accessed = true
	}

	notes := []string{
		"Deterministic local heuristics over regular files only; no code was executed, no file was written and no network request was made. Symlinks are not followed and credential/vendor/build directories are excluded.",
		"Review leads are not vulnerability findings: rules are regex/text shapes plus conservative same-file taint-lite linkage, with no interprocedural dataflow or reachability analysis. Validate each lead in context and through scoped testing; scanning never records a finding or affects coverage.",
		"Secret-rule matches never include an excerpt; excerpts and taint-source snippets for other rules are bounded, control-stripped and credential-redacted.",
	}
	payload := sastCommandResult{
		Provenance:         provenance,
		MachineObserved:    true,
		NetworkRequestMade: false,
		RepositoryAccessed: accessed,
		CodeExecuted:       false,
		FilesystemWritten:  false,
		Input:              inputKind,
		Path:               display,
		Summary:            result.Summary,
		Files:              result.Files,
		Leads:              result.Findings,
		RuleCatalog:        result.RuleCatalog,
		SkippedFiles:       result.SkippedFiles,
		Truncated:          result.Truncated,
		FilesTruncated:     result.FilesTruncated,
		Notes:              notes,
	}

	if opts.JSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(payload)
	}

	fmt.Fprintf(out, "# scanned %d file(s), %d byte(s); %d lead(s), %d skipped\n",
		result.Summary.FilesScanned, result.Summary.BytesScanned, len(result.Findings), result.Summary.FilesSkipped)
	if result.Truncated {
		fmt.Fprintln(out, "# output truncated by scan bounds (see files_truncated / skipped files)")
	}
	if len(result.Findings) == 0 {
		fmt.Fprintln(out, "no heuristic leads matched")
	}
	for _, lead := range result.Findings {
		fmt.Fprintf(out, "%s:%d [%s/%s] %s: %s\n", lead.Path, lead.Line, lead.Category, lead.Confidence, lead.RuleID, lead.Title)
		if lead.Excerpt != "" {
			fmt.Fprintf(out, "    %s\n", lead.Excerpt)
		}
		if lead.Source != nil && lead.Source.Excerpt != "" {
			fmt.Fprintf(out, "    source (line %d, %s): %s\n", lead.Source.Line, lead.Source.Kind, lead.Source.Excerpt)
		}
	}
	fmt.Fprintln(out, "# Leads are deterministic review heuristics, not findings or coverage; validate in context.")
	return nil
}
