package database

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"kestrel/internal/agentgraph"
)

// SaveAgentGraph stores a run's agent-graph snapshot under its conversation id,
// preserving the original creation time and advancing the version on each save.
// The snapshot is normalized and validated before it is written, so a malformed
// team can never reach the store.
func (db *DB) SaveAgentGraph(g *agentgraph.Snapshot) (*agentgraph.Snapshot, error) {
	if g == nil {
		return nil, fmt.Errorf("agent graph is nil")
	}
	g.ConversationID = strings.TrimSpace(g.ConversationID)
	if g.ConversationID == "" {
		return nil, fmt.Errorf("agent graph requires a conversation id")
	}
	if err := g.Normalize(); err != nil {
		return nil, err
	}

	existing, err := db.GetAgentGraph(g.ConversationID)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	if existing != nil {
		g.CreatedAt = existing.CreatedAt
		g.Version = existing.Version + 1
	} else if g.CreatedAt.IsZero() {
		g.CreatedAt = now
	}
	g.UpdatedAt = now

	body, err := json.Marshal(g)
	if err != nil {
		return nil, fmt.Errorf("encode agent graph: %w", err)
	}
	if _, err := db.Exec(
		`INSERT INTO agent_graph_snapshots (conversation_id, project_id, orchestration, root_id, version, body_json, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(conversation_id) DO UPDATE SET
		     project_id = excluded.project_id,
		     orchestration = excluded.orchestration,
		     root_id = excluded.root_id,
		     version = excluded.version,
		     body_json = excluded.body_json,
		     updated_at = excluded.updated_at`,
		g.ConversationID, g.ProjectID, g.Orchestration, g.RootID, g.Version, string(body), g.CreatedAt, g.UpdatedAt,
	); err != nil {
		return nil, fmt.Errorf("save agent graph failed: %w", err)
	}
	return g, nil
}

// GetAgentGraph returns the stored snapshot for a conversation, or nil when none
// has been recorded.
func (db *DB) GetAgentGraph(conversationID string) (*agentgraph.Snapshot, error) {
	conversationID = strings.TrimSpace(conversationID)
	if conversationID == "" {
		return nil, fmt.Errorf("conversation id is required")
	}
	row := db.QueryRow(`SELECT body_json FROM agent_graph_snapshots WHERE conversation_id = ?`, conversationID)
	var body string
	if err := row.Scan(&body); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("get agent graph failed: %w", err)
	}
	var g agentgraph.Snapshot
	if err := json.Unmarshal([]byte(body), &g); err != nil {
		return nil, fmt.Errorf("decode agent graph: %w", err)
	}
	return &g, nil
}

// ListAgentGraphs returns a project's snapshots, most recently updated first.
func (db *DB) ListAgentGraphs(projectID string) ([]*agentgraph.Snapshot, error) {
	projectID = strings.TrimSpace(projectID)
	if projectID == "" {
		return nil, fmt.Errorf("project id is required")
	}
	rows, err := db.Query(
		`SELECT body_json FROM agent_graph_snapshots WHERE project_id = ? ORDER BY updated_at DESC, conversation_id ASC`,
		projectID,
	)
	if err != nil {
		return nil, fmt.Errorf("list agent graphs failed: %w", err)
	}
	defer rows.Close()

	out := make([]*agentgraph.Snapshot, 0)
	for rows.Next() {
		var body string
		if err := rows.Scan(&body); err != nil {
			return nil, fmt.Errorf("scan agent graph failed: %w", err)
		}
		var g agentgraph.Snapshot
		if err := json.Unmarshal([]byte(body), &g); err != nil {
			return nil, fmt.Errorf("decode agent graph: %w", err)
		}
		out = append(out, &g)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate agent graphs failed: %w", err)
	}
	return out, nil
}

// DeleteAgentGraph removes a conversation's snapshot. It reports whether a row
// was actually removed.
func (db *DB) DeleteAgentGraph(conversationID string) (bool, error) {
	conversationID = strings.TrimSpace(conversationID)
	if conversationID == "" {
		return false, fmt.Errorf("conversation id is required")
	}
	res, err := db.Exec(`DELETE FROM agent_graph_snapshots WHERE conversation_id = ?`, conversationID)
	if err != nil {
		return false, fmt.Errorf("delete agent graph failed: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("delete agent graph failed: %w", err)
	}
	return n > 0, nil
}
