package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"kestrel/internal/database"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"
	"kestrel/internal/playbook"

	"go.uber.org/zap"
)

// registerPlaybookTools exposes Kestrel's named workflow presets to the agent.
//
// A preset is a deterministic, built-in graph for a common job — quick recon, a
// web assessment, a findings digest, a regression re-test — with the agent
// instructions and tool calls already wired. Until now the only way to reach
// them was the `kestrel playbook` command, so the agent could not adopt a
// shipped methodology or seed one for the workflow engine. These tools give it
// that reach: it can list the presets, read one to follow its steps, and seed
// one into the workflow-definition store under the engine's own validator.
func registerPlaybookTools(mcpServer *mcp.Server, db *database.DB, logger *zap.Logger) {
	if mcpServer == nil {
		return
	}

	listTool := mcp.Tool{
		Name: builtin.ToolListPlaybooks,
		Description: "List Kestrel's named workflow presets (playbooks): deterministic, built-in graphs for common jobs " +
			"(recon, a web assessment, a findings digest, a regression re-test). " +
			"Read one with get_playbook to follow its steps, or seed it for the workflow engine with install_playbook.",
		ShortDescription: "List Kestrel's named workflow presets (playbooks)",
		InputSchema: map[string]interface{}{
			"type":       "object",
			"properties": map[string]interface{}{},
		},
	}
	mcpServer.RegisterTool(listTool, func(_ context.Context, _ map[string]interface{}) (*mcp.ToolResult, error) {
		all := playbook.All()
		var b strings.Builder
		fmt.Fprintf(&b, "%d playbook preset(s):\n", len(all))
		for _, p := range all {
			tags := ""
			if len(p.Tags) > 0 {
				tags = " [" + strings.Join(p.Tags, ", ") + "]"
			}
			fmt.Fprintf(&b, "\n- %s — %s%s\n  %s\n", p.Name, p.Title, tags, p.Description)
		}
		b.WriteString("\nUse get_playbook with a name to read the full graph, or install_playbook to seed it into the workflow engine.")
		return textResult(b.String(), false), nil
	})

	getTool := mcp.Tool{
		Name: builtin.ToolGetPlaybook,
		Description: "Read one named workflow preset (playbook) in full: its purpose, the ordered steps, and the exact graph " +
			"the workflow engine would run. Use it to adopt a shipped methodology step by step, or to inspect a preset before installing it.",
		ShortDescription: "Read a named workflow preset (playbook) and its steps",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"name": map[string]interface{}{
					"type":        "string",
					"description": "The preset name, e.g. quick-recon, web-assessment, findings-digest, regression-retest. An optional `playbook-` prefix is accepted.",
				},
			},
			"required": []string{"name"},
		},
	}
	mcpServer.RegisterTool(getTool, func(_ context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		name := strArg(args, "name")
		p, ok := playbook.Get(name)
		if !ok {
			return textResult(fmt.Sprintf("error: no such playbook %q (available: %s)", strings.TrimSpace(name), strings.Join(playbook.Names(), ", ")), true), nil
		}
		var b strings.Builder
		fmt.Fprintf(&b, "Playbook %s — %s\n", p.Name, p.Title)
		if len(p.Tags) > 0 {
			fmt.Fprintf(&b, "Tags: %s\n", strings.Join(p.Tags, ", "))
		}
		fmt.Fprintf(&b, "%s\n\nWorkflow id when installed: %s\n\nSteps:\n", p.Description, playbook.ID(p.Name))
		for _, step := range playbookSteps(p.Graph) {
			fmt.Fprintf(&b, "  %d. [%s] %s\n", step.index, step.typ, step.label)
			if step.detail != "" {
				fmt.Fprintf(&b, "     %s\n", step.detail)
			}
		}
		b.WriteString("\nGraph JSON:\n")
		b.WriteString(prettyJSON(p.Graph))
		return textResult(strings.TrimRight(b.String(), "\n"), false), nil
	})

	installTool := mcp.Tool{
		Name: builtin.ToolInstallPlaybook,
		Description: "Seed a named workflow preset (playbook) into the workflow-definition store so the engine (or the console) can run it as " +
			"`playbook-<name>`. The preset is validated by the engine's own graph validator first, so a graph that would not compile is refused, " +
			"and a byte-identical re-install is a no-op rather than a version bump — safe to repeat. Requires the workflow:write permission with all scope because workflow definitions are shared.",
		ShortDescription: "Seed a named workflow preset (playbook) into the workflow engine",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"name": map[string]interface{}{
					"type":        "string",
					"description": "The preset name to install, e.g. quick-recon, web-assessment, findings-digest, regression-retest.",
				},
			},
			"required": []string{"name"},
		},
	}
	mcpServer.RegisterTool(installTool, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		if db == nil {
			return textResult("error: no database is available in this deployment", true), nil
		}
		name := strArg(args, "name")
		if strings.TrimSpace(name) == "" {
			return textResult(fmt.Sprintf("error: name is required (available: %s)", strings.Join(playbook.Names(), ", ")), true), nil
		}
		p, res, err := playbook.Install(ctx, db, name)
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		if logger != nil {
			logger.Info("playbook installed via agent",
				zap.String("playbook", p.Name),
				zap.String("workflow_id", res.ID),
				zap.Int("version", res.Version),
				zap.Bool("created", res.Created),
				zap.Bool("changed", res.Changed),
			)
		}
		switch {
		case !res.Changed:
			return textResult(fmt.Sprintf("Playbook %s was already installed as workflow %s (version %d, unchanged).", p.Name, res.ID, res.Version), false), nil
		case res.Created:
			return textResult(fmt.Sprintf("Installed playbook %s as workflow %s (version 1, enabled). The workflow engine can now run it.", p.Name, res.ID), false), nil
		default:
			return textResult(fmt.Sprintf("Updated playbook %s as workflow %s (version %d, enabled).", p.Name, res.ID, res.Version), false), nil
		}
	})
}

// playbookStep is one node of a preset, rendered for a reader.
type playbookStep struct {
	index  int
	typ    string
	label  string
	detail string
}

// playbookSteps extracts a readable, ordered step list from a preset graph.
// Node order in a shipped preset is the intended reading order; the graph's
// edges carry the real execution order, but for a human- or model-readable
// overview the declared order is enough and never invents a step.
func playbookSteps(graph string) []playbookStep {
	var g struct {
		Nodes []struct {
			ID     string         `json:"id"`
			Type   string         `json:"type"`
			Label  string         `json:"label"`
			Config map[string]any `json:"config"`
		} `json:"nodes"`
	}
	if err := json.Unmarshal([]byte(graph), &g); err != nil {
		return nil
	}
	out := make([]playbookStep, 0, len(g.Nodes))
	for _, n := range g.Nodes {
		typ := strings.ToLower(strings.TrimSpace(n.Type))
		if typ == "start" || typ == "output" {
			continue
		}
		label := strings.TrimSpace(n.Label)
		if label == "" {
			label = n.ID
		}
		step := playbookStep{index: len(out) + 1, typ: typ, label: label}
		switch typ {
		case "agent":
			step.detail = firstLine(strAny(n.Config["instruction"]))
		case "tool":
			step.detail = "tool: " + strAny(n.Config["tool_name"])
		case "condition":
			step.detail = "when: " + strAny(n.Config["expression"])
		}
		out = append(out, step)
	}
	return out
}

// firstLine returns the first non-empty line of s, trimmed, for a one-line step
// summary. An empty input yields an empty string rather than a placeholder.
func firstLine(s string) string {
	for _, line := range strings.Split(strings.TrimSpace(s), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			return line
		}
	}
	return ""
}

// strAny coerces a JSON value to a trimmed string, empty when absent.
func strAny(v interface{}) string {
	s, _ := v.(string)
	return strings.TrimSpace(s)
}

// prettyJSON re-indents a JSON document; invalid JSON is returned unchanged so a
// renderer never turns a parse failure into a second failure.
func prettyJSON(raw string) string {
	var buf bytes.Buffer
	if err := json.Indent(&buf, []byte(raw), "", "  "); err != nil {
		return strings.TrimSpace(raw)
	}
	return buf.String()
}
