package main

import (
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
	"kestrel/internal/threatmodel"

	"go.uber.org/zap"
)

// threatModelCommandOptions carries the parsed `kestrel threat-model` invocation.
type threatModelCommandOptions struct {
	Action    string
	Target    string
	ProjectID string
	File      string
	JSON      bool
}

// runThreatModelCommand dispatches the `threat-model` sub-actions. show/list/
// delete read or remove a stored model; set upserts one from a JSON document so
// a model authored once is reused by later runs.
func runThreatModelCommand(out io.Writer, opts threatModelCommandOptions, cfg *config.Config) error {
	action := strings.ToLower(strings.TrimSpace(opts.Action))
	if action == "" {
		action = "list"
	}
	if cfg == nil {
		return clierr.Wrap(clierr.CodeConfig, errors.New("no configuration available"))
	}

	switch action {
	case "list":
		return withThreatModelDB(cfg, func(db *database.DB) error {
			return runThreatModelList(out, db, opts)
		})
	case "show", "get":
		return withThreatModelDB(cfg, func(db *database.DB) error {
			return runThreatModelShow(out, db, opts)
		})
	case "set", "put", "upsert":
		return withThreatModelDB(cfg, func(db *database.DB) error {
			return runThreatModelSet(out, db, opts)
		})
	case "delete", "rm", "remove":
		return withThreatModelDB(cfg, func(db *database.DB) error {
			return runThreatModelDelete(out, db, opts)
		})
	default:
		return clierr.New(clierr.CodeUsage, fmt.Sprintf("unknown threat-model action %q (want: list, show, set, delete)", opts.Action))
	}
}

// withThreatModelDB opens the configured datastore, runs fn, and closes it.
func withThreatModelDB(cfg *config.Config, fn func(*database.DB) error) error {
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
	return fn(db)
}

// threatModelProjectID is the project the command operates on.
func threatModelProjectID(opts threatModelCommandOptions) (string, error) {
	id := strings.TrimSpace(opts.ProjectID)
	if id == "" {
		return "", clierr.New(clierr.CodeUsage, "threat-model requires -project <id>")
	}
	return id, nil
}

func runThreatModelList(out io.Writer, db *database.DB, opts threatModelCommandOptions) error {
	projectID, err := threatModelProjectID(opts)
	if err != nil {
		return err
	}
	models, err := db.ListThreatModels(projectID)
	if err != nil {
		return clierr.Wrap(clierr.CodeDatabase, err)
	}
	if opts.JSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if models == nil {
			models = []*threatmodel.Model{}
		}
		return enc.Encode(models)
	}
	if len(models) == 0 {
		fmt.Fprintf(out, "No threat models are recorded for project %s.\n", projectID)
		return nil
	}
	fmt.Fprintf(out, "%d threat model(s) for project %s:\n", len(models), projectID)
	for _, m := range models {
		fmt.Fprintf(out, "  %-40s v%d  updated %s\n", m.Identity, m.Version, m.UpdatedAt.Format("2006-01-02"))
		fmt.Fprintf(out, "  %-40s %s\n", "", m.Summary)
	}
	return nil
}

func runThreatModelShow(out io.Writer, db *database.DB, opts threatModelCommandOptions) error {
	projectID, err := threatModelProjectID(opts)
	if err != nil {
		return err
	}
	target := strings.TrimSpace(opts.Target)
	if target == "" {
		return clierr.New(clierr.CodeUsage, "threat-model show requires a target (e.g. `kestrel threat-model show https://app.example.test`)")
	}
	model, err := db.GetThreatModel(projectID, threatmodel.Identity(target))
	if err != nil {
		return clierr.Wrap(clierr.CodeDatabase, err)
	}
	if model == nil {
		return clierr.New(clierr.CodeNotFound, fmt.Sprintf("no threat model recorded for %s (identity %s)", target, threatmodel.Identity(target)))
	}
	if opts.JSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(model)
	}
	fmt.Fprint(out, renderThreatModelText(model))
	return nil
}

func runThreatModelSet(out io.Writer, db *database.DB, opts threatModelCommandOptions) error {
	projectID, err := threatModelProjectID(opts)
	if err != nil {
		return err
	}
	raw, err := readThreatModelInput(opts.File)
	if err != nil {
		return err
	}
	var model threatmodel.Model
	if err := json.Unmarshal(raw, &model); err != nil {
		return clierr.Wrap(clierr.CodeUsage, fmt.Errorf("parse threat model JSON: %w", err))
	}
	if strings.TrimSpace(model.Target) == "" && strings.TrimSpace(opts.Target) != "" {
		model.Target = opts.Target
	}
	model.ProjectID = projectID
	saved, err := db.UpsertThreatModel(&model)
	if err != nil {
		return clierr.Wrap(clierr.CodeUsage, err)
	}
	if opts.JSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(saved)
	}
	fmt.Fprintf(out, "Saved threat model for %s (identity %s, version %d, %d threat(s)).\n",
		saved.Target, saved.Identity, saved.Version, len(saved.Threats))
	return nil
}

func runThreatModelDelete(out io.Writer, db *database.DB, opts threatModelCommandOptions) error {
	projectID, err := threatModelProjectID(opts)
	if err != nil {
		return err
	}
	target := strings.TrimSpace(opts.Target)
	if target == "" {
		return clierr.New(clierr.CodeUsage, "threat-model delete requires a target")
	}
	identity := threatmodel.Identity(target)
	removed, err := db.DeleteThreatModel(projectID, identity)
	if err != nil {
		return clierr.Wrap(clierr.CodeDatabase, err)
	}
	if !removed {
		return clierr.New(clierr.CodeNotFound, fmt.Sprintf("no threat model recorded for %s (identity %s)", target, identity))
	}
	fmt.Fprintf(out, "Deleted threat model %s.\n", identity)
	return nil
}

// readThreatModelInput reads the model JSON from a file, or stdin when the path
// is "-" or empty.
func readThreatModelInput(path string) ([]byte, error) {
	path = strings.TrimSpace(path)
	if path == "" || path == "-" {
		data, err := io.ReadAll(os.Stdin)
		if err != nil {
			return nil, clierr.Wrap(clierr.CodeUsage, fmt.Errorf("read threat model from stdin: %w", err))
		}
		return data, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, clierr.Wrap(clierr.CodeUsage, fmt.Errorf("read threat model file: %w", err))
	}
	return data, nil
}

// renderThreatModelText formats a model for the terminal.
func renderThreatModelText(m *threatmodel.Model) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Threat model for %s (identity %s, v%d, updated %s)\n", m.Target, m.Identity, m.Version, m.UpdatedAt.Format("2006-01-02"))
	fmt.Fprintf(&b, "summary: %s\n", m.Summary)
	writeThreatModelList(&b, "assets", m.Assets)
	writeThreatModelList(&b, "trust boundaries", m.TrustBoundaries)
	writeThreatModelList(&b, "entry points", m.EntryPoints)
	writeThreatModelList(&b, "assumptions", m.Assumptions)
	if len(m.Threats) > 0 {
		fmt.Fprintf(&b, "threats (%d):\n", len(m.Threats))
		for i, t := range m.Threats {
			fmt.Fprintf(&b, "  %d. %s [likelihood %s, impact %s]\n", i+1, t.Title, emptyAsNone(t.Likelihood), emptyAsNone(t.Impact))
			writeThreatModelList(&b, "     mitigations", t.Mitigations)
		}
	}
	return b.String()
}

func writeThreatModelList(b *strings.Builder, label string, items []string) {
	if len(items) == 0 {
		return
	}
	fmt.Fprintf(b, "%s: %s\n", label, strings.Join(items, "; "))
}

func emptyAsNone(s string) string {
	if strings.TrimSpace(s) == "" {
		return "none"
	}
	return s
}
