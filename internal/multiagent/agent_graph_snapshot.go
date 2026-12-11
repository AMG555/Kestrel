package multiagent

import (
	"strings"

	"kestrel/internal/agentgraph"
	"kestrel/internal/config"
	"kestrel/internal/database"

	"go.uber.org/zap"
)

// runAgentGraphRootID is the id of the coordinator node in a run's snapshot.
const runAgentGraphRootID = "coordinator"

// saveRunAgentGraph builds and persists the initial agent-graph snapshot of a
// run from its configured team. It reports whether a snapshot was written; a
// nil datastore, an empty conversation or a persistence error all yield false so
// the caller never fails a run over snapshotting.
func saveRunAgentGraph(db *database.DB, logger *zap.Logger, orchMode, conversationID, projectID string, subs []config.MultiAgentSubConfig) bool {
	if db == nil || strings.TrimSpace(conversationID) == "" {
		return false
	}
	members := make([]agentgraph.Member, 0, len(subs))
	for _, sub := range subs {
		role := strings.TrimSpace(sub.BindRole)
		if role == "" {
			role = strings.TrimSpace(sub.Description)
		}
		if role == "" {
			role = strings.TrimSpace(sub.Name)
		}
		members = append(members, agentgraph.Member{
			ID:   strings.TrimSpace(sub.ID),
			Name: strings.TrimSpace(sub.Name),
			Role: role,
		})
	}
	graph := agentgraph.FromTeam(orchMode, runAgentGraphRootID, "Coordinator", members)
	graph.ConversationID = strings.TrimSpace(conversationID)
	graph.ProjectID = strings.TrimSpace(projectID)
	if _, err := db.SaveAgentGraph(graph); err != nil {
		if logger != nil {
			logger.Warn("failed to save run agent graph snapshot", zap.String("conversationId", conversationID), zap.Error(err))
		}
		return false
	}
	return true
}

// finalizeRunAgentGraph closes out a run's snapshot when the run returns: on a
// clean return every non-terminal agent becomes completed (a child that never
// ran is recorded as stopped), and on a returned error the coordinator is marked
// failed and any still-running child crashed. A budget-paused agent is left
// parked, which is what keeps a paused run resumable. Because this runs on every
// normal return, an outstanding (resumable) snapshot means the process died
// before the run ended.
func finalizeRunAgentGraph(db *database.DB, logger *zap.Logger, conversationID string, runErr error) {
	if db == nil || strings.TrimSpace(conversationID) == "" {
		return
	}
	graph, err := db.GetAgentGraph(conversationID)
	if err != nil || graph == nil {
		if err != nil && logger != nil {
			logger.Warn("failed to load run agent graph for finalize", zap.String("conversationId", conversationID), zap.Error(err))
		}
		return
	}
	for i := range graph.Agents {
		a := &graph.Agents[i]
		if a.Status == agentgraph.StatusBudgetPaused {
			continue
		}
		isRoot := a.ID == graph.RootID
		switch {
		case runErr != nil && isRoot:
			a.Status = agentgraph.StatusFailed
		case runErr != nil && a.Status == agentgraph.StatusRunning:
			a.Status = agentgraph.StatusCrashed
		case runErr != nil:
			a.Status = agentgraph.StatusStopped
		case isRoot:
			a.Status = agentgraph.StatusCompleted
		case a.Status == agentgraph.StatusRunning:
			a.Status = agentgraph.StatusCompleted
		default:
			a.Status = agentgraph.StatusStopped
		}
	}
	if _, err := db.SaveAgentGraph(graph); err != nil && logger != nil {
		logger.Warn("failed to finalize run agent graph", zap.String("conversationId", conversationID), zap.Error(err))
	}
}
