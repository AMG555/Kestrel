package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"kestrel/internal/agentgraph"
	"kestrel/internal/clierr"
	"kestrel/internal/config"
	"kestrel/internal/database"

	"go.uber.org/zap"
)

// agentGraphCommandOptions carries the parsed `kestrel agent-graph` invocation.
type agentGraphCommandOptions struct {
	Action         string
	ConversationID string
	ProjectID      string
	JSON           bool
}

// runAgentGraphCommand dispatches the `agent-graph` sub-actions: show reads one
// run's persisted team and per-agent status, list enumerates a project's runs,
// and delete removes a run's snapshot.
func runAgentGraphCommand(out io.Writer, opts agentGraphCommandOptions, cfg *config.Config) error {
	action := strings.ToLower(strings.TrimSpace(opts.Action))
	if action == "" {
		action = "list"
	}
	if cfg == nil {
		return clierr.Wrap(clierr.CodeConfig, errors.New("no configuration available"))
	}

	switch action {
	case "list":
		return withAgentGraphDB(cfg, func(db *database.DB) error { return runAgentGraphList(out, db, opts) })
	case "show", "get":
		return withAgentGraphDB(cfg, func(db *database.DB) error { return runAgentGraphShow(out, db, opts) })
	case "delete", "rm", "remove":
		return withAgentGraphDB(cfg, func(db *database.DB) error { return runAgentGraphDelete(out, db, opts) })
	default:
		return clierr.New(clierr.CodeUsage, fmt.Sprintf("unknown agent-graph action %q (want: list, show, delete)", opts.Action))
	}
}

// withAgentGraphDB opens the configured datastore, runs fn, and closes it.
func withAgentGraphDB(cfg *config.Config, fn func(*database.DB) error) error {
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

func runAgentGraphList(out io.Writer, db *database.DB, opts agentGraphCommandOptions) error {
	projectID := strings.TrimSpace(opts.ProjectID)
	if projectID == "" {
		return clierr.New(clierr.CodeUsage, "agent-graph list requires -project <id>")
	}
	graphs, err := db.ListAgentGraphs(projectID)
	if err != nil {
		return clierr.Wrap(clierr.CodeDatabase, err)
	}
	if opts.JSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if graphs == nil {
			graphs = []*agentgraph.Snapshot{}
		}
		return enc.Encode(graphs)
	}
	if len(graphs) == 0 {
		fmt.Fprintf(out, "No agent-graph snapshots are recorded for project %s.\n", projectID)
		return nil
	}
	fmt.Fprintf(out, "%d agent-graph snapshot(s) for project %s:\n", len(graphs), projectID)
	for _, g := range graphs {
		state := "resumable"
		if !g.Resumable() {
			state = "finished"
		}
		fmt.Fprintf(out, "  %-36s %-9s %-9s %d agent(s)  updated %s\n",
			g.ConversationID, g.Orchestration, state, len(g.Agents), g.UpdatedAt.Format("2006-01-02 15:04"))
	}
	return nil
}

func runAgentGraphShow(out io.Writer, db *database.DB, opts agentGraphCommandOptions) error {
	conversationID := strings.TrimSpace(opts.ConversationID)
	if conversationID == "" {
		return clierr.New(clierr.CodeUsage, "agent-graph show requires a conversation id (-conversation <id>)")
	}
	graph, err := db.GetAgentGraph(conversationID)
	if err != nil {
		return clierr.Wrap(clierr.CodeDatabase, err)
	}
	if graph == nil {
		return clierr.New(clierr.CodeNotFound, fmt.Sprintf("no agent graph recorded for conversation %s", conversationID))
	}
	if opts.JSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(graph)
	}
	fmt.Fprint(out, renderAgentGraphText(graph))
	return nil
}

func runAgentGraphDelete(out io.Writer, db *database.DB, opts agentGraphCommandOptions) error {
	conversationID := strings.TrimSpace(opts.ConversationID)
	if conversationID == "" {
		return clierr.New(clierr.CodeUsage, "agent-graph delete requires a conversation id (-conversation <id>)")
	}
	removed, err := db.DeleteAgentGraph(conversationID)
	if err != nil {
		return clierr.Wrap(clierr.CodeDatabase, err)
	}
	if !removed {
		return clierr.New(clierr.CodeNotFound, fmt.Sprintf("no agent graph recorded for conversation %s", conversationID))
	}
	fmt.Fprintf(out, "Deleted agent graph for conversation %s.\n", conversationID)
	return nil
}

// renderAgentGraphText formats a snapshot as an indented tree.
func renderAgentGraphText(g *agentgraph.Snapshot) string {
	var b strings.Builder
	resumable := "no"
	if g.Resumable() {
		resumable = "yes"
	}
	fmt.Fprintf(&b, "agent graph for run %s (v%d, orchestration %s, resumable %s)\n",
		g.ConversationID, g.Version, dashIfEmpty(g.Orchestration), resumable)
	childrenByParent := map[string][]agentgraph.Agent{}
	for _, a := range g.Agents {
		childrenByParent[a.ParentID] = append(childrenByParent[a.ParentID], a)
	}
	if root := g.Root(); root != nil {
		writeAgentLine(&b, *root, 0)
	} else {
		b.WriteString("- (no root agent)\n")
	}
	var walk func(id string, depth int)
	walk = func(id string, depth int) {
		children := childrenByParent[id]
		sort.Slice(children, func(i, j int) bool { return children[i].ID < children[j].ID })
		for _, a := range children {
			writeAgentLine(&b, a, depth)
			walk(a.ID, depth+1)
		}
	}
	walk(g.RootID, 1)
	return b.String()
}

func writeAgentLine(b *strings.Builder, a agentgraph.Agent, depth int) {
	indent := strings.Repeat("  ", depth)
	line := fmt.Sprintf("%s- %s [%s]", indent, a.ID, a.Status)
	if a.Role != "" {
		line += " role=" + a.Role
	}
	if a.Summary != "" {
		line += " — " + truncateForCLI(a.Summary, 200)
	}
	b.WriteString(line + "\n")
}

func dashIfEmpty(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func truncateForCLI(s string, limit int) string {
	r := []rune(s)
	if len(r) <= limit {
		return s
	}
	return string(r[:limit])
}
