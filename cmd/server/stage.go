package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"kestrel/internal/clierr"
	"kestrel/internal/config"
	"kestrel/internal/project"
)

// stageCommandOptions carries the parsed `kestrel stage` invocation.
type stageCommandOptions struct {
	Files         []string
	Project       string
	Conversation  string
	As            string
	WorkspaceRoot string
	MaxBytes      int64
	Force         bool
	List          bool
	JSON          bool
}

// runStageCommand stages operator-supplied files (a wordlist, a specification,
// a notes file) into a session workspace so the agent can read them from the
// directory it is told to work in, rather than being pointed at a path outside
// it. Every file is copied with the workspace path-safety guards and recorded
// with its SHA-256 so the provenance of an input survives into a review.
func runStageCommand(out io.Writer, opts stageCommandOptions, cfg *config.Config) error {
	if cfg == nil {
		return clierr.Wrap(clierr.CodeConfig, errors.New("no configuration available"))
	}
	base := strings.TrimSpace(opts.WorkspaceRoot)
	if base == "" {
		base = cfg.Agent.WorkspaceRootDir
	}
	root := project.WorkspaceRootDir(base, opts.Project, opts.Conversation)

	if opts.List {
		entries, err := project.ReadStagedManifest(root)
		if err != nil {
			return clierr.Wrap(clierr.CodeStagingFailed, err)
		}
		return printStagedEntries(out, entries, opts.JSON)
	}

	files := make([]string, 0, len(opts.Files))
	for _, f := range opts.Files {
		if s := strings.TrimSpace(f); s != "" {
			files = append(files, s)
		}
	}
	if len(files) == 0 {
		return clierr.New(clierr.CodeUsage, "stage requires at least one file to stage (or -stage-list to inspect what is already staged)")
	}
	if strings.TrimSpace(opts.As) != "" && len(files) > 1 {
		return clierr.New(clierr.CodeUsage, "-as names a single destination and cannot be used when staging more than one file")
	}

	// An operator who turns the credential path guard off has opted out of it
	// here too; otherwise the resolved destination is checked against the same
	// deny list the agent's file tools use.
	deniedPaths := []string{}
	if cfg.Security.PathGuardEffective() {
		deniedPaths = cfg.Security.DeniedPathsEffective()
	}

	staged := make([]project.StagedFile, 0, len(files))
	for _, f := range files {
		s, err := project.StageFile(f, root, project.StageOptions{
			Name:        opts.As,
			MaxBytes:    opts.MaxBytes,
			DeniedPaths: deniedPaths,
			Force:       opts.Force,
		})
		if err != nil {
			return clierr.Wrap(clierr.CodeStagingFailed, err)
		}
		staged = append(staged, s)
	}
	return printStagedFiles(out, staged, opts.JSON)
}

func printStagedFiles(out io.Writer, staged []project.StagedFile, asJSON bool) error {
	if asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(staged)
	}
	for _, s := range staged {
		fmt.Fprintf(out, "staged %s -> %s (%d bytes, sha256 %s)\n", s.Source, s.Relative, s.Size, s.SHA256)
	}
	return nil
}

func printStagedEntries(out io.Writer, entries []project.StagedFile, asJSON bool) error {
	if asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(entries)
	}
	if len(entries) == 0 {
		fmt.Fprintln(out, "no staged files")
		return nil
	}
	for _, s := range entries {
		fmt.Fprintf(out, "%s  %s  (%d bytes, sha256 %s)\n", s.StagedAt.Format(time.RFC3339), s.Relative, s.Size, s.SHA256)
	}
	return nil
}
