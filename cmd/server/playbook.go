package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"kestrel/internal/clierr"
	"kestrel/internal/config"
	"kestrel/internal/database"
	"kestrel/internal/playbook"
	"kestrel/internal/workflow"

	"go.uber.org/zap"
)

// playbookCommandOptions carries the parsed `kestrel playbook` invocation.
type playbookCommandOptions struct {
	Action string
	Name   string
	JSON   bool
}

// runPlaybookCommand dispatches the `playbook` sub-actions. list/show/dry-run
// read only the shipped presets; install also seeds the workflow-definition
// store.
func runPlaybookCommand(out io.Writer, opts playbookCommandOptions, cfg *config.Config) error {
	action := strings.ToLower(strings.TrimSpace(opts.Action))
	if action == "" {
		action = "list"
	}
	switch action {
	case "list":
		return runPlaybookList(out, opts.JSON)
	case "show":
		return runPlaybookShow(out, opts)
	case "dry-run", "dryrun":
		return runPlaybookDryRun(out, opts)
	case "install":
		return runPlaybookInstall(out, opts, cfg)
	default:
		return clierr.New(clierr.CodeUsage, fmt.Sprintf("unknown playbook action %q (want: list, show, install, dry-run)", opts.Action))
	}
}

func runPlaybookList(out io.Writer, asJSON bool) error {
	all := playbook.All()
	if asJSON {
		type item struct {
			Name        string   `json:"name"`
			ID          string   `json:"id"`
			Title       string   `json:"title"`
			Description string   `json:"description"`
			Tags        []string `json:"tags,omitempty"`
		}
		items := make([]item, 0, len(all))
		for _, p := range all {
			items = append(items, item{Name: p.Name, ID: playbook.ID(p.Name), Title: p.Title, Description: p.Description, Tags: p.Tags})
		}
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(items)
	}
	fmt.Fprintf(out, "%d playbook preset(s):\n", len(all))
	for _, p := range all {
		fmt.Fprintf(out, "  %-18s %s\n", p.Name, p.Title)
		fmt.Fprintf(out, "  %-18s %s\n", "", p.Description)
	}
	fmt.Fprintln(out, "\nInstall one with: kestrel playbook install <name>")
	return nil
}

// resolvePreset turns the requested name into a preset or a usage/not-found
// error.
func resolvePreset(name string) (playbook.Preset, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return playbook.Preset{}, clierr.New(clierr.CodeUsage, "playbook requires a name (e.g. `kestrel playbook show quick-recon`)")
	}
	p, ok := playbook.Get(name)
	if !ok {
		return playbook.Preset{}, clierr.New(clierr.CodeNotFound, fmt.Sprintf("no such playbook %q (available: %s)", name, strings.Join(playbook.Names(), ", ")))
	}
	return p, nil
}

func runPlaybookShow(out io.Writer, opts playbookCommandOptions) error {
	p, err := resolvePreset(opts.Name)
	if err != nil {
		return err
	}
	if opts.JSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{
			"name":        p.Name,
			"id":          playbook.ID(p.Name),
			"title":       p.Title,
			"description": p.Description,
			"tags":        p.Tags,
			"graph":       json.RawMessage(p.Graph),
		})
	}
	fmt.Fprintf(out, "Playbook: %s (%s)\n", p.Name, p.Title)
	fmt.Fprintf(out, "Workflow id: %s\n", playbook.ID(p.Name))
	fmt.Fprintf(out, "%s\n\n", p.Description)
	fmt.Fprintln(out, p.Graph)
	return nil
}

func runPlaybookDryRun(out io.Writer, opts playbookCommandOptions) error {
	p, err := resolvePreset(opts.Name)
	if err != nil {
		return err
	}
	if verr := workflow.ValidateGraphJSON(context.Background(), p.Graph); verr != nil {
		return clierr.Wrap(clierr.CodeRuntime, fmt.Errorf("playbook %q is not a valid graph: %w", p.Name, verr))
	}
	res, err := workflow.DryRunGraphJSON(context.Background(), p.Graph, map[string]any{"message": "playbook dry-run"})
	if err != nil {
		return clierr.Wrap(clierr.CodeRuntime, fmt.Errorf("playbook %q dry-run: %w", p.Name, err))
	}
	if opts.JSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(res)
	}
	fmt.Fprintf(out, "Playbook %s dry-run: %d node(s) executed, %d skipped.\n", p.Name, len(res.Executed), len(res.Skipped))
	for _, step := range res.Trace {
		status, _ := step["status"].(string)
		label, _ := step["label"].(string)
		typ, _ := step["type"].(string)
		fmt.Fprintf(out, "  [%s] %s (%s)\n", status, label, typ)
	}
	return nil
}

func runPlaybookInstall(out io.Writer, opts playbookCommandOptions, cfg *config.Config) error {
	p, err := resolvePreset(opts.Name)
	if err != nil {
		return err
	}
	if cfg == nil {
		return clierr.Wrap(clierr.CodeConfig, errors.New("no configuration available"))
	}
	if verr := workflow.ValidateGraphJSON(context.Background(), p.Graph); verr != nil {
		return clierr.Wrap(clierr.CodeRuntime, fmt.Errorf("refusing to install an invalid playbook %q: %w", p.Name, verr))
	}

	dbPath := strings.TrimSpace(cfg.Database.Path)
	if dbPath == "" {
		dbPath = "data/conversations.db"
	}
	if dir := filepath.Dir(dbPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return clierr.Wrap(clierr.CodeDatabase, fmt.Errorf("create database directory: %w", err))
		}
	}
	db, err := database.NewDB(dbPath, zap.NewNop())
	if err != nil {
		return clierr.Wrap(clierr.CodeDatabase, fmt.Errorf("open database: %w", err))
	}
	defer db.Close()

	id := playbook.ID(p.Name)
	existing, err := db.GetWorkflowDefinition(id)
	if err != nil {
		return clierr.Wrap(clierr.CodeDatabase, fmt.Errorf("look up workflow: %w", err))
	}
	// Idempotent: a byte-identical re-install is a no-op, not a version bump.
	if existing != nil && existing.GraphJSON == p.Graph && existing.Name == p.Title && existing.Description == p.Description {
		fmt.Fprintf(out, "Playbook %s already installed as %s (version %d, unchanged).\n", p.Name, id, existing.Version)
		return nil
	}
	wf := &database.WorkflowDefinition{
		ID:          id,
		Name:        p.Title,
		Description: p.Description,
		Version:     1,
		GraphJSON:   p.Graph,
		Enabled:     true,
	}
	if err := db.UpsertWorkflowDefinition(wf); err != nil {
		return clierr.Wrap(clierr.CodeDatabase, fmt.Errorf("install playbook: %w", err))
	}
	if existing == nil {
		fmt.Fprintf(out, "Installed playbook %s as workflow %s (version 1, enabled).\n", p.Name, id)
	} else {
		fmt.Fprintf(out, "Updated playbook %s as workflow %s (version %d, enabled).\n", p.Name, id, existing.Version+1)
	}
	return nil
}
