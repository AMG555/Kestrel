package main

import (
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"kestrel/internal/coderskill"
)

// defaultSkillsRoot is where Claude Code discovers project Agent Skills when no
// explicit root is given. Any client can be targeted with -skills-path.
const defaultSkillsRoot = ".claude/skills"

type skillsCommandOptions struct {
	Action string
	Names  []string
	Path   string
	Force  bool
	JSON   bool
}

// runSkillsCommand implements `kestrel skills <list|print|install>`, the
// consumer-facing distribution of the embedded SKILL.md packs.
func runSkillsCommand(w io.Writer, opts skillsCommandOptions) error {
	action := strings.ToLower(strings.TrimSpace(opts.Action))
	switch action {
	case "", "list":
		action = "list"
	case "print", "install":
	default:
		return fmt.Errorf("unknown skills action %q (want: list, print, install)", opts.Action)
	}

	switch action {
	case "list":
		return runSkillsList(w, opts)
	case "print":
		return runSkillsPrint(w, opts)
	case "install":
		return runSkillsInstall(w, opts)
	}
	return nil
}

func runSkillsList(w io.Writer, opts skillsCommandOptions) error {
	packs := coderskill.Packs()
	if opts.JSON {
		rows := make([]map[string]string, 0, len(packs))
		for _, p := range packs {
			rows = append(rows, map[string]string{"name": p.Name, "description": p.Description})
		}
		return writeJSONLine(w, map[string]interface{}{"skills": rows})
	}
	fmt.Fprintln(w, "Installable Kestrel skill packs for coding agents:")
	for _, p := range packs {
		fmt.Fprintf(w, "  %-16s %s\n", p.Name, p.Description)
	}
	return nil
}

func runSkillsPrint(w io.Writer, opts skillsCommandOptions) error {
	packs, err := coderskill.Select(opts.Names)
	if err != nil {
		return err
	}
	for i, p := range packs {
		if i > 0 {
			fmt.Fprintln(w)
		}
		if _, err := w.Write(p.Content); err != nil {
			return err
		}
		if n := len(p.Content); n == 0 || p.Content[n-1] != '\n' {
			fmt.Fprintln(w)
		}
	}
	return nil
}

func runSkillsInstall(w io.Writer, opts skillsCommandOptions) error {
	packs, err := coderskill.Select(opts.Names)
	if err != nil {
		return err
	}
	root := strings.TrimSpace(opts.Path)
	if root == "" {
		root = defaultSkillsRoot
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		abs = root
	}

	type installResult struct {
		Name    string `json:"name"`
		Path    string `json:"path"`
		Changed bool   `json:"changed"`
	}
	results := make([]installResult, 0, len(packs))
	for _, p := range packs {
		dest, changed, err := coderskill.Install(p, abs, opts.Force)
		if err != nil {
			return err
		}
		results = append(results, installResult{Name: p.Name, Path: dest, Changed: changed})
	}

	if opts.JSON {
		return writeJSONLine(w, map[string]interface{}{"root": abs, "installed": results})
	}
	for _, r := range results {
		state := "installed"
		if !r.Changed {
			state = "already installed"
		}
		fmt.Fprintf(w, "%s: %s\n  %s\n", state, r.Name, r.Path)
	}
	return nil
}
