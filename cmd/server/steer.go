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
	"kestrel/internal/steering"

	"go.uber.org/zap"
)

// steerCommandOptions carries the parsed `kestrel steer` invocation.
type steerCommandOptions struct {
	Action         string
	ConversationID string
	Kind           string
	Target         string
	Text           string
	Actor          string
	IncludeAll     bool
	JSON           bool
}

// runSteerCommand dispatches the `steer` sub-actions: add records a live
// steering directive for a running scan, list shows a conversation's directives
// and clear removes them. `add` writes to the same datastore a running server
// reads, so an agent that pulls directives (check_steering_directives) sees one
// written from the command line.
func runSteerCommand(out io.Writer, opts steerCommandOptions, cfg *config.Config) error {
	action := strings.ToLower(strings.TrimSpace(opts.Action))
	if action == "" {
		action = "list"
	}
	if cfg == nil {
		return clierr.Wrap(clierr.CodeConfig, errors.New("no configuration available"))
	}

	switch action {
	case "list", "ls":
		return withSteeringDB(cfg, func(db *database.DB) error { return runSteerList(out, db, opts) })
	case "add":
		return withSteeringDB(cfg, func(db *database.DB) error { return runSteerAdd(out, db, opts) })
	case "clear", "delete", "rm":
		return withSteeringDB(cfg, func(db *database.DB) error { return runSteerClear(out, db, opts) })
	default:
		return clierr.New(clierr.CodeUsage, fmt.Sprintf("unknown steer action %q (want: add, list, clear)", opts.Action))
	}
}

// withSteeringDB opens the configured datastore, runs fn, and closes it.
func withSteeringDB(cfg *config.Config, fn func(*database.DB) error) error {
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

func runSteerAdd(out io.Writer, db *database.DB, opts steerCommandOptions) error {
	conversationID := strings.TrimSpace(opts.ConversationID)
	if conversationID == "" {
		return clierr.New(clierr.CodeUsage, "steer add requires -conversation <id>")
	}
	directive := &steering.Directive{
		ConversationID: conversationID,
		Kind:           steering.Kind(strings.TrimSpace(opts.Kind)),
		Target:         strings.TrimSpace(opts.Target),
		Text:           strings.TrimSpace(opts.Text),
		Actor:          strings.TrimSpace(opts.Actor),
	}
	saved, err := db.EnqueueSteeringDirective(directive)
	if err != nil {
		return clierr.Wrap(clierr.CodeUsage, err)
	}
	if opts.JSON {
		return json.NewEncoder(out).Encode(saved)
	}
	fmt.Fprintf(out, "Recorded %s steering directive %s for conversation %s.\n", saved.Kind, saved.ID, saved.ConversationID)
	fmt.Fprintf(out, "  %s\n", saved.Summary())
	return nil
}

func runSteerList(out io.Writer, db *database.DB, opts steerCommandOptions) error {
	conversationID := strings.TrimSpace(opts.ConversationID)
	if conversationID == "" {
		return clierr.New(clierr.CodeUsage, "steer list requires -conversation <id>")
	}
	directives, err := db.ListSteeringDirectives(conversationID, opts.IncludeAll, 0)
	if err != nil {
		return clierr.Wrap(clierr.CodeDatabase, err)
	}
	if opts.JSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if directives == nil {
			directives = []*steering.Directive{}
		}
		return enc.Encode(directives)
	}
	if len(directives) == 0 {
		fmt.Fprintf(out, "No steering directives for conversation %s.\n", conversationID)
		return nil
	}
	fmt.Fprintf(out, "%d steering directive(s) for conversation %s:\n", len(directives), conversationID)
	for _, d := range directives {
		fmt.Fprintf(out, "  %-9s %-9s %-10s %s\n", d.Status, d.Kind, d.Actor, d.Summary())
	}
	return nil
}

func runSteerClear(out io.Writer, db *database.DB, opts steerCommandOptions) error {
	conversationID := strings.TrimSpace(opts.ConversationID)
	if conversationID == "" {
		return clierr.New(clierr.CodeUsage, "steer clear requires -conversation <id>")
	}
	removed, err := db.DeleteSteeringDirectives(conversationID)
	if err != nil {
		return clierr.Wrap(clierr.CodeDatabase, err)
	}
	fmt.Fprintf(out, "Removed %d steering directive(s) for conversation %s.\n", removed, conversationID)
	return nil
}
