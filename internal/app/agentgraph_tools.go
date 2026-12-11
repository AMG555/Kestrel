package app

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"kestrel/internal/agentgraph"
	"kestrel/internal/database"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"

	"go.uber.org/zap"
)

// registerAgentGraphTools registers the run's agent-graph tools. A supervised
// run is a team: a coordinator and its specialist sub-agents. These tools let an
// agent read the team and its per-agent status (so a coordinator can see who is
// doing what) and record its own status as it moves between running, waiting,
// completed and stopped, so a crashed or budget-paused run can be inspected and
// resumed with its team intact.
func registerAgentGraphTools(mcpServer *mcp.Server, db *database.DB, logger *zap.Logger) {
	if mcpServer == nil || db == nil {
		return
	}

	viewTool := mcp.Tool{
		Name: builtin.ToolViewAgentGraph,
		Description: "Show this run's agent graph: the coordinator and its sub-agents, each with its role and current status " +
			"(running / waiting / completed / stopped / crashed / failed / budget_paused). " +
			"Use it to see who is doing what before delegating, or to decide whether an interrupted run can be resumed.",
		ShortDescription: "Show the run's agent graph and per-agent status",
		InputSchema: map[string]interface{}{
			"type":       "object",
			"properties": map[string]interface{}{},
		},
	}
	mcpServer.RegisterTool(viewTool, func(ctx context.Context, _ map[string]interface{}) (*mcp.ToolResult, error) {
		convID := conversationIDFromToolCtx(ctx)
		if convID == "" {
			return textResult("error: no active conversation; the agent graph is scoped to a run", true), nil
		}
		graph, err := db.GetAgentGraph(convID)
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		if graph == nil {
			return textResult("No agent graph has been recorded for this run.", false), nil
		}
		return textResult(renderAgentGraph(graph), false), nil
	})

	recordTool := mcp.Tool{
		Name: builtin.ToolRecordAgentStatus,
		Description: "Record the status of one agent in this run's graph (Normally an agent records its own status; a coordinator " +
			"may record a child's). Status is one of running | waiting | completed | stopped | crashed | failed | budget_paused. " +
			"Set summary to a short note on what the agent did or why it stopped; it replaces the agent's previous summary.",
		ShortDescription: "Record an agent's status in the run's agent graph",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"agent_id": map[string]interface{}{"type": "string", "description": "Id of the agent to update (as shown by view_agent_graph)."},
				"status": map[string]interface{}{
					"type": "string",
					"enum": []string{"running", "waiting", "completed", "stopped", "crashed", "failed", "budget_paused"},
				},
				"summary": map[string]interface{}{"type": "string", "description": "Short note on what the agent did or why it stopped."},
			},
			"required": []string{"agent_id", "status"},
		},
	}
	mcpServer.RegisterTool(recordTool, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		convID := conversationIDFromToolCtx(ctx)
		if convID == "" {
			return textResult("error: no active conversation; the agent graph is scoped to a run", true), nil
		}
		agentID := strArg(args, "agent_id")
		if agentID == "" {
			return textResult("error: agent_id is required", true), nil
		}
		graph, err := db.GetAgentGraph(convID)
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		if graph == nil {
			return textResult("No agent graph has been recorded for this run; there is nothing to update.", false), nil
		}
		if err := graph.SetStatus(agentID, agentgraph.Status(strArg(args, "status")), strArg(args, "summary")); err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		if _, err := db.SaveAgentGraph(graph); err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		agent := graph.Find(agentID)
		if logger != nil {
			logger.Info("agent graph status recorded",
				zap.String("conversation_id", convID),
				zap.String("agent_id", agentID),
				zap.String("status", string(agent.Status)),
			)
		}
		return textResult(fmt.Sprintf("Agent %s is now %s.", agentID, agent.Status), false), nil
	})
}

// renderAgentGraph formats a snapshot as an indented tree rooted at the
// coordinator, so a reader sees the delegation structure at a glance.
func renderAgentGraph(g *agentgraph.Snapshot) string {
	if g == nil {
		return "No agent graph."
	}
	var b strings.Builder
	resumable := "no"
	if g.Resumable() {
		resumable = "yes"
	}
	fmt.Fprintf(&b, "agent graph for run %s (v%d, orchestration %s, resumable %s)\n",
		g.ConversationID, g.Version, agOrDash(g.Orchestration), resumable)
	childrenByParent := map[string][]agentgraph.Agent{}
	for _, a := range g.Agents {
		childrenByParent[a.ParentID] = append(childrenByParent[a.ParentID], a)
	}
	var walk func(id string, depth int)
	walk = func(id string, depth int) {
		children := childrenByParent[id]
		sort.Slice(children, func(i, j int) bool { return children[i].ID < children[j].ID })
		for _, a := range children {
			indent := strings.Repeat("  ", depth)
			line := fmt.Sprintf("%s- %s [%s]", indent, a.ID, a.Status)
			if a.Role != "" {
				line += " role=" + a.Role
			}
			if a.Summary != "" {
				line += " — " + truncateRunes(a.Summary, 200)
			}
			b.WriteString(line + "\n")
			walk(a.ID, depth+1)
		}
	}
	root := g.Root()
	if root == nil {
		b.WriteString("  (no root agent)\n")
	} else {
		line := fmt.Sprintf("- %s [%s]", root.ID, root.Status)
		if root.Role != "" {
			line += " role=" + root.Role
		}
		if root.Summary != "" {
			line += " — " + truncateRunes(root.Summary, 200)
		}
		b.WriteString(line + "\n")
	}
	walk(g.RootID, 1)
	return strings.TrimRight(b.String(), "\n")
}

// agOrDash renders an empty string as a dash for display.
func agOrDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}
