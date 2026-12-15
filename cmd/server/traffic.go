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
	"kestrel/internal/toolguard"
	"kestrel/internal/traffic"

	"go.uber.org/zap"
)

// trafficCommandOptions carries the parsed `kestrel traffic` invocation.
type trafficCommandOptions struct {
	Action string
	ID     string
	Host   string
	Method string
	Status int
	URL    string
	Body   string
	Limit  int
	Out    string
	JSON   bool
}

// runTrafficCommand dispatches the `traffic` sub-actions over the recorded
// outbound HTTP exchange log: list, show, replay, export (HAR) and clear. The
// log is populated only when the server ran with traffic.enabled; the command
// reads the same durable store the server writes.
func runTrafficCommand(out io.Writer, opts trafficCommandOptions, cfg *config.Config) error {
	action := strings.ToLower(strings.TrimSpace(opts.Action))
	if action == "" {
		action = "list"
	}
	if cfg == nil {
		return clierr.Wrap(clierr.CodeConfig, errors.New("no configuration available"))
	}
	switch action {
	case "list", "ls":
		return withTrafficDB(cfg, func(store *database.TrafficStore) error { return runTrafficList(out, store, opts) })
	case "show", "get":
		return withTrafficDB(cfg, func(store *database.TrafficStore) error { return runTrafficShow(out, store, opts) })
	case "replay":
		return withTrafficDB(cfg, func(store *database.TrafficStore) error { return runTrafficReplay(out, store, opts) })
	case "export", "har":
		return withTrafficDB(cfg, func(store *database.TrafficStore) error { return runTrafficExport(out, store, opts) })
	case "clear":
		return withTrafficDB(cfg, func(store *database.TrafficStore) error { return runTrafficClear(out, store) })
	default:
		return clierr.New(clierr.CodeUsage, fmt.Sprintf("unknown traffic action %q (want: list, show, replay, export, clear)", opts.Action))
	}
}

// withTrafficDB opens the configured datastore, wraps a traffic store over it,
// and closes it when fn returns.
func withTrafficDB(cfg *config.Config, fn func(*database.TrafficStore) error) error {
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
	return fn(database.NewTrafficStore(db, cfg.Traffic.EffectiveMaxExchanges()))
}

func trafficFilterFromOptions(opts trafficCommandOptions) traffic.Filter {
	limit := opts.Limit
	if limit <= 0 {
		limit = 50
	}
	return traffic.Filter{
		Host:         strings.TrimSpace(opts.Host),
		Method:       strings.TrimSpace(opts.Method),
		Status:       opts.Status,
		URLContains:  strings.TrimSpace(opts.URL),
		BodyContains: strings.TrimSpace(opts.Body),
		Limit:        limit,
	}
}

func runTrafficList(out io.Writer, store *database.TrafficStore, opts trafficCommandOptions) error {
	exchanges, err := store.List(context.Background(), trafficFilterFromOptions(opts))
	if err != nil {
		return clierr.Wrap(clierr.CodeDatabase, err)
	}
	if opts.JSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if exchanges == nil {
			exchanges = []*traffic.Exchange{}
		}
		return enc.Encode(exchanges)
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(out, "No recorded exchanges match. (The traffic log is populated only when traffic.enabled is set.)")
		return nil
	}
	fmt.Fprintf(out, "%d recorded exchange(s):\n", len(exchanges))
	for _, e := range exchanges {
		status := fmt.Sprintf("%d", e.Status)
		if e.Status == 0 {
			status = "ERR"
		}
		fmt.Fprintf(out, "  %s  %-6s %-3s %s\n", shortID(e.ID), e.Method, status, clipLine(e.URL, 100))
		if e.Error != "" {
			fmt.Fprintf(out, "      error: %s\n", clipLine(e.Error, 120))
		}
	}
	return nil
}

func runTrafficShow(out io.Writer, store *database.TrafficStore, opts trafficCommandOptions) error {
	id := strings.TrimSpace(opts.ID)
	if id == "" {
		return clierr.New(clierr.CodeUsage, "traffic show requires -traffic-id <id>")
	}
	ex, ok, err := store.Get(context.Background(), id)
	if err != nil {
		return clierr.Wrap(clierr.CodeDatabase, err)
	}
	if !ok {
		return clierr.New(clierr.CodeDatabase, "no recorded exchange with id "+id)
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(ex)
}

func runTrafficReplay(out io.Writer, store *database.TrafficStore, opts trafficCommandOptions) error {
	id := strings.TrimSpace(opts.ID)
	if id == "" {
		return clierr.New(clierr.CodeUsage, "traffic replay requires -traffic-id <id>")
	}
	ex, ok, err := store.Get(context.Background(), id)
	if err != nil {
		return clierr.Wrap(clierr.CodeDatabase, err)
	}
	if !ok {
		return clierr.New(clierr.CodeDatabase, "no recorded exchange with id "+id)
	}
	// The replay leaves the process, so enforce the same baseline egress guard
	// the server applies (IMDS/link-local blocked) even in this short-lived CLI.
	toolguard.SetGlobalEgressGuard(toolguard.NewEgressGuard(nil))

	replayed, replayErr := traffic.Replay(context.Background(), store, ex, nil, "cli")
	if replayed == nil {
		return clierr.Wrap(clierr.CodeRuntime, replayErr)
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	if err := enc.Encode(replayed); err != nil {
		return clierr.Wrap(clierr.CodeConfig, err)
	}
	if replayErr != nil {
		return clierr.Wrap(clierr.CodeRuntime, replayErr)
	}
	return nil
}

func runTrafficExport(out io.Writer, store *database.TrafficStore, opts trafficCommandOptions) error {
	exchanges, err := store.List(context.Background(), trafficFilterFromOptions(opts))
	if err != nil {
		return clierr.Wrap(clierr.CodeDatabase, err)
	}
	raw, err := traffic.ToHAR(exchanges, "kestrel")
	if err != nil {
		return clierr.Wrap(clierr.CodeConfig, err)
	}
	dest := strings.TrimSpace(opts.Out)
	if dest == "" || dest == "-" {
		_, werr := out.Write(raw)
		if werr != nil {
			return clierr.Wrap(clierr.CodeConfig, werr)
		}
		fmt.Fprintln(out)
		return nil
	}
	if err := os.WriteFile(dest, raw, 0o644); err != nil {
		return clierr.Wrap(clierr.CodeConfig, err)
	}
	fmt.Fprintf(out, "Wrote HAR for %d exchange(s) to %s.\n", len(exchanges), dest)
	return nil
}

func runTrafficClear(out io.Writer, store *database.TrafficStore) error {
	n, err := store.Clear(context.Background())
	if err != nil {
		return clierr.Wrap(clierr.CodeDatabase, err)
	}
	fmt.Fprintf(out, "Cleared %d recorded exchange(s).\n", n)
	return nil
}

func shortID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

func clipLine(s string, limit int) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) <= limit {
		return s
	}
	return s[:limit] + "…"
}
