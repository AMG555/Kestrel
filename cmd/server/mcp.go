package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"kestrel/internal/atomicfile"
	"kestrel/internal/mcpinstall"
)

// defaultMCPStdioCommand is the binary a wired client is told to launch. It is
// the standalone stdio MCP server (cmd/mcp-stdio), kept separate from the web
// server so a client can attach without running the HTTP UI.
const defaultMCPStdioCommand = "kestrel-mcp-stdio"

type mcpCommandOptions struct {
	Action     string
	ClientID   string
	ServerName string
	Command    string
	Path       string
	Force      bool
	ConfigPath string
	JSON       bool
}

type mcpTarget struct {
	Client     mcpinstall.Client
	ClientID   string
	Path       string
	IsExplicit bool
}

// runMCPCommand implements `kestrel mcp <install|uninstall|list|print>`.
func runMCPCommand(w io.Writer, opts mcpCommandOptions) error {
	action := strings.ToLower(strings.TrimSpace(opts.Action))
	switch action {
	case "":
		action = "list"
	case "status":
		action = "list"
	case "install", "uninstall", "list", "print":
	default:
		return fmt.Errorf("unknown mcp action %q (want: install, uninstall, list, print)", opts.Action)
	}

	if action == "list" {
		return runMCPList(w, opts)
	}

	target, err := resolveMCPTarget(opts)
	if err != nil {
		return err
	}

	entry, err := mcpEntry(opts)
	if err != nil {
		return err
	}

	switch action {
	case "print":
		raw, err := json.MarshalIndent(entry, "", "  ")
		if err != nil {
			return err
		}
		fmt.Fprintf(w, "%s\n", raw)
		return nil

	case "install":
		doc, err := readMCPDoc(target.Path)
		if err != nil {
			return err
		}
		out, changed, err := mcpinstall.UpsertServer(doc, opts.ServerName, entry, opts.Force)
		if err != nil {
			return err
		}
		if changed {
			if err := writeMCPDoc(target.Path, out); err != nil {
				return err
			}
		}
		return reportMCPResult(w, opts, target, "installed", changed)

	case "uninstall":
		doc, err := readMCPDoc(target.Path)
		if err != nil {
			return err
		}
		out, changed, err := mcpinstall.RemoveServer(doc, opts.ServerName)
		if err != nil {
			return err
		}
		if changed {
			if err := writeMCPDoc(target.Path, out); err != nil {
				return err
			}
		}
		return reportMCPResult(w, opts, target, "uninstalled", changed)
	}
	return nil
}

func reportMCPResult(w io.Writer, opts mcpCommandOptions, target mcpTarget, verb string, changed bool) error {
	state := verb
	if !changed {
		state = "already " + verb
	}
	if opts.JSON {
		return writeJSONLine(w, map[string]interface{}{
			"client":  target.ClientID,
			"path":    target.Path,
			"server":  opts.ServerName,
			"action":  verb,
			"changed": changed,
			"state":   state,
		})
	}
	if changed {
		fmt.Fprintf(w, "%s MCP server %q for %s\n  config: %s\n", verb, opts.ServerName, target.ClientID, target.Path)
	} else {
		fmt.Fprintf(w, "%s: MCP server %q for %s is already in the desired state\n  config: %s\n", state, opts.ServerName, target.ClientID, target.Path)
	}
	return nil
}

func runMCPList(w io.Writer, opts mcpCommandOptions) error {
	projectDir, _ := os.Getwd()
	homeDir, _ := os.UserHomeDir()

	targets := make([]mcpTarget, 0, len(mcpinstall.Clients())+1)
	for _, c := range mcpinstall.Clients() {
		path, err := c.Path(projectDir, homeDir)
		if err != nil {
			continue
		}
		targets = append(targets, mcpTarget{Client: c, ClientID: c.ID, Path: path})
	}
	if strings.TrimSpace(opts.Path) != "" {
		abs, err := filepath.Abs(strings.TrimSpace(opts.Path))
		if err != nil {
			abs = strings.TrimSpace(opts.Path)
		}
		targets = append(targets, mcpTarget{ClientID: "custom", Path: abs, IsExplicit: true})
	}

	rows := make([]map[string]interface{}, 0, len(targets))
	for _, t := range targets {
		row := map[string]interface{}{
			"client": t.ClientID,
			"path":   t.Path,
			"exists": false,
			"wired":  false,
		}
		if _, err := os.Stat(t.Path); err == nil {
			row["exists"] = true
			if doc, err := readMCPDoc(t.Path); err == nil {
				if _, ok, gerr := mcpinstall.GetServer(doc, opts.ServerName); gerr == nil && ok {
					row["wired"] = true
				}
			}
		}
		rows = append(rows, row)
	}

	if opts.JSON {
		return writeJSONLine(w, map[string]interface{}{"server": opts.ServerName, "clients": rows})
	}
	fmt.Fprintf(w, "MCP client wiring for server %q:\n", opts.ServerName)
	for _, row := range rows {
		status := "not configured"
		if row["wired"] == true {
			status = "WIRED"
		} else if row["exists"] == true {
			status = "config present, server not wired"
		}
		fmt.Fprintf(w, "  %-16s %-5s %s\n", row["client"], status, row["path"])
	}
	return nil
}

func resolveMCPTarget(opts mcpCommandOptions) (mcpTarget, error) {
	if p := strings.TrimSpace(opts.Path); p != "" {
		abs, err := filepath.Abs(p)
		if err != nil {
			abs = p
		}
		return mcpTarget{ClientID: "custom", Path: abs, IsExplicit: true}, nil
	}
	client, ok := mcpinstall.LookupClient(opts.ClientID)
	if !ok {
		known := make([]string, 0, len(mcpinstall.Clients()))
		for _, c := range mcpinstall.Clients() {
			known = append(known, c.ID)
		}
		return mcpTarget{}, fmt.Errorf("unknown client %q (want one of: %s; or pass -path)", opts.ClientID, strings.Join(known, ", "))
	}
	projectDir, _ := os.Getwd()
	homeDir, _ := os.UserHomeDir()
	path, err := client.Path(projectDir, homeDir)
	if err != nil {
		return mcpTarget{}, err
	}
	return mcpTarget{Client: client, ClientID: client.ID, Path: path}, nil
}

func mcpEntry(opts mcpCommandOptions) (mcpinstall.Entry, error) {
	command := strings.TrimSpace(opts.Command)
	if command == "" {
		command = defaultMCPStdioCommand
	}
	cfg := strings.TrimSpace(opts.ConfigPath)
	if cfg == "" {
		cfg = "config.yaml"
	}
	absCfg, err := filepath.Abs(cfg)
	if err != nil {
		absCfg = cfg
	}
	return mcpinstall.Entry{Command: command, Args: []string{"-config", absCfg}}, nil
}

func readMCPDoc(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return data, nil
}

func writeMCPDoc(path string, data []byte) error {
	if dir := filepath.Dir(path); dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create %s: %w", dir, err)
		}
	}
	if err := atomicfile.WriteFile(path, data, 0o644); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

func writeJSONLine(w io.Writer, v interface{}) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "%s\n", raw)
	return err
}
