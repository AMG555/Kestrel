package database

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"kestrel/internal/exploration"

	"github.com/google/uuid"
)

const explorationNodeColumns = `id, project_id, conversation_id, kind, title, body, status, claimed_by, result, created_at, updated_at`

// SaveExplorationNode persists one task exploration-graph node atomically with
// any validated project-resource anchors and an optional lineage edge from a
// parent node in the same task graph. Limits are enforced inside the
// transaction so the graph cannot grow past the configured bounds.
func (db *DB) SaveExplorationNode(projectID, conversationID string, node *exploration.Node, parentID, edgeKind string, limits exploration.Limits) (*exploration.Node, error) {
	projectID = strings.TrimSpace(projectID)
	conversationID = strings.TrimSpace(conversationID)
	if projectID == "" || conversationID == "" {
		return nil, fmt.Errorf("project id and conversation id are required")
	}
	if node == nil {
		return nil, fmt.Errorf("node is nil")
	}
	if node.ID != "" || node.ProjectID != "" || node.ConversationID != "" {
		return nil, fmt.Errorf("node id and scope are assigned by storage")
	}
	if err := exploration.NormalizeNode(node); err != nil {
		return nil, err
	}
	parentID = strings.TrimSpace(parentID)
	edgeKind = strings.ToLower(strings.TrimSpace(edgeKind))
	if parentID != "" && edgeKind == "" {
		edgeKind = exploration.EdgeDerivedFrom
	}
	if parentID == "" && edgeKind != "" {
		return nil, fmt.Errorf("edge_kind requires parent_id")
	}

	tx, err := db.Begin()
	if err != nil {
		return nil, fmt.Errorf("begin exploration node save: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if err := validateConversationProjectTx(tx, projectID, conversationID); err != nil {
		return nil, err
	}
	if limits.MaxNodes > 0 {
		var count int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM exploration_nodes WHERE project_id = ?`, projectID).Scan(&count); err != nil {
			return nil, fmt.Errorf("count exploration nodes failed: %w", err)
		}
		if count >= limits.MaxNodes {
			return nil, fmt.Errorf("exploration graph reached its node limit (%d)", limits.MaxNodes)
		}
	}
	if node.Kind == exploration.KindIntent && limits.MaxOpenIntents > 0 {
		var count int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM exploration_nodes
			WHERE project_id = ? AND kind = ? AND status IN (?, ?)`,
			projectID, exploration.KindIntent, exploration.StatusPending, exploration.StatusClaimed).Scan(&count); err != nil {
			return nil, fmt.Errorf("count open exploration intents failed: %w", err)
		}
		if count >= limits.MaxOpenIntents {
			return nil, fmt.Errorf("exploration intent queue reached its open-intent limit (%d)", limits.MaxOpenIntents)
		}
	}

	now := time.Now().UTC()
	node.ID = uuid.NewString()
	node.ProjectID = projectID
	node.ConversationID = conversationID
	node.CreatedAt = now
	node.UpdatedAt = now
	if _, err := tx.Exec(
		`INSERT INTO exploration_nodes (`+explorationNodeColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		node.ID, node.ProjectID, node.ConversationID, node.Kind, node.Title, node.Body,
		node.Status, node.ClaimedBy, node.Result, node.CreatedAt, node.UpdatedAt,
	); err != nil {
		return nil, fmt.Errorf("insert exploration node failed: %w", err)
	}

	for _, anchor := range node.Anchors {
		if err := validateExplorationAnchorTx(tx, projectID, anchor); err != nil {
			return nil, err
		}
		if _, err := tx.Exec(
			`INSERT INTO exploration_anchors (id, project_id, node_id, resource_type, resource_id, created_at)
			 VALUES (?, ?, ?, ?, ?, ?)`,
			uuid.NewString(), projectID, node.ID, anchor.ResourceType, anchor.ResourceID, now,
		); err != nil {
			return nil, fmt.Errorf("insert exploration anchor failed: %w", err)
		}
	}

	if parentID != "" {
		var parentConversation string
		var exists int
		err := tx.QueryRow(`SELECT 1, conversation_id FROM exploration_nodes WHERE id = ? AND project_id = ?`, parentID, projectID).
			Scan(&exists, &parentConversation)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("parent node not found in project graph")
		}
		if err != nil {
			return nil, fmt.Errorf("load exploration parent failed: %w", err)
		}
		if parentConversation != conversationID {
			return nil, fmt.Errorf("parent node belongs to a different task graph")
		}
		edge := &exploration.Edge{
			ProjectID:  projectID,
			FromNodeID: parentID,
			ToNodeID:   node.ID,
			Kind:       edgeKind,
			CreatedAt:  now,
		}
		if err := exploration.NormalizeEdge(edge); err != nil {
			return nil, err
		}
		if limits.MaxEdges > 0 {
			var count int
			if err := tx.QueryRow(`SELECT COUNT(*) FROM exploration_edges WHERE project_id = ?`, projectID).Scan(&count); err != nil {
				return nil, fmt.Errorf("count exploration edges failed: %w", err)
			}
			if count >= limits.MaxEdges {
				return nil, fmt.Errorf("exploration graph reached its edge limit (%d)", limits.MaxEdges)
			}
		}
		if _, err := tx.Exec(
			`INSERT INTO exploration_edges (id, project_id, from_node_id, to_node_id, kind, label, created_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?)`,
			uuid.NewString(), edge.ProjectID, edge.FromNodeID, edge.ToNodeID, edge.Kind, edge.Label, edge.CreatedAt,
		); err != nil {
			return nil, fmt.Errorf("insert exploration edge failed: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit exploration node save: %w", err)
	}
	return node, nil
}

// LinkExplorationNodes adds a directed lineage edge between two existing nodes
// in the same task graph. Re-linking the same pair and kind is idempotent and
// returns the existing edge.
func (db *DB) LinkExplorationNodes(projectID, conversationID, fromID, toID, kind, label string, limits exploration.Limits) (*exploration.Edge, error) {
	projectID = strings.TrimSpace(projectID)
	conversationID = strings.TrimSpace(conversationID)
	if projectID == "" || conversationID == "" {
		return nil, fmt.Errorf("project id and conversation id are required")
	}
	now := time.Now().UTC()
	edge := &exploration.Edge{
		ProjectID:  projectID,
		FromNodeID: fromID,
		ToNodeID:   toID,
		Kind:       kind,
		Label:      label,
		CreatedAt:  now,
	}
	if err := exploration.NormalizeEdge(edge); err != nil {
		return nil, err
	}

	tx, err := db.Begin()
	if err != nil {
		return nil, fmt.Errorf("begin exploration link: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := validateConversationProjectTx(tx, projectID, conversationID); err != nil {
		return nil, err
	}
	for _, nodeID := range []string{edge.FromNodeID, edge.ToNodeID} {
		var nodeConversation string
		err := tx.QueryRow(`SELECT conversation_id FROM exploration_nodes WHERE id = ? AND project_id = ?`, nodeID, projectID).Scan(&nodeConversation)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("exploration node %s not found in project graph", nodeID)
		}
		if err != nil {
			return nil, fmt.Errorf("load exploration node failed: %w", err)
		}
		if nodeConversation != conversationID {
			return nil, fmt.Errorf("both nodes must belong to the current task graph")
		}
	}

	var existingID string
	var existingCreated time.Time
	err = tx.QueryRow(
		`SELECT id, created_at FROM exploration_edges
		 WHERE project_id = ? AND from_node_id = ? AND to_node_id = ? AND kind = ?`,
		projectID, edge.FromNodeID, edge.ToNodeID, edge.Kind,
	).Scan(&existingID, &existingCreated)
	if err == nil {
		edge.ID = existingID
		edge.CreatedAt = existingCreated
		if err := tx.Commit(); err != nil {
			return nil, fmt.Errorf("commit exploration link read: %w", err)
		}
		return edge, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("check existing exploration edge failed: %w", err)
	}
	if limits.MaxEdges > 0 {
		var count int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM exploration_edges WHERE project_id = ?`, projectID).Scan(&count); err != nil {
			return nil, fmt.Errorf("count exploration edges failed: %w", err)
		}
		if count >= limits.MaxEdges {
			return nil, fmt.Errorf("exploration graph reached its edge limit (%d)", limits.MaxEdges)
		}
	}
	edge.ID = uuid.NewString()
	if _, err := tx.Exec(
		`INSERT INTO exploration_edges (id, project_id, from_node_id, to_node_id, kind, label, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		edge.ID, edge.ProjectID, edge.FromNodeID, edge.ToNodeID, edge.Kind, edge.Label, edge.CreatedAt,
	); err != nil {
		return nil, fmt.Errorf("insert exploration edge failed: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit exploration link: %w", err)
	}
	return edge, nil
}

// ClaimExplorationIntent atomically moves the oldest pending intent in the
// task graph to claimed. It returns nil, nil when no pending intent exists.
// When an optional lease duration is positive, claimed intents whose updated_at
// is older than the lease are first returned to pending inside the same
// transaction, so a crashed worker does not hold an intent forever. With no
// lease (the default) claims never expire automatically.
func (db *DB) ClaimExplorationIntent(projectID, conversationID, claimedBy string, lease ...time.Duration) (*exploration.Node, error) {
	projectID = strings.TrimSpace(projectID)
	conversationID = strings.TrimSpace(conversationID)
	if projectID == "" || conversationID == "" {
		return nil, fmt.Errorf("project id and conversation id are required")
	}
	worker, err := exploration.ValidateIntentClaim(claimedBy)
	if err != nil {
		return nil, err
	}
	var claimLease time.Duration
	if len(lease) > 0 && lease[0] > 0 {
		claimLease = lease[0]
		if claimLease > 24*time.Hour {
			claimLease = 24 * time.Hour
		}
	}
	for attempt := 0; attempt < 5; attempt++ {
		tx, err := db.Begin()
		if err != nil {
			return nil, fmt.Errorf("begin exploration intent claim: %w", err)
		}
		if err := validateConversationProjectTx(tx, projectID, conversationID); err != nil {
			_ = tx.Rollback()
			return nil, err
		}
		now := time.Now().UTC()
		if claimLease > 0 {
			cutoff := now.Add(-claimLease)
			if _, err := tx.Exec(
				`UPDATE exploration_nodes SET status = ?, claimed_by = '', result = '', updated_at = ?
				 WHERE project_id = ? AND conversation_id = ? AND kind = ? AND status = ? AND updated_at <= ?`,
				exploration.StatusPending, now, projectID, conversationID,
				exploration.KindIntent, exploration.StatusClaimed, cutoff,
			); err != nil {
				_ = tx.Rollback()
				return nil, fmt.Errorf("reclaim expired exploration intents failed: %w", err)
			}
		}
		var id string
		err = tx.QueryRow(
			`SELECT id FROM exploration_nodes
			 WHERE project_id = ? AND conversation_id = ? AND kind = ? AND status = ?
			 ORDER BY created_at ASC, id ASC LIMIT 1`,
			projectID, conversationID, exploration.KindIntent, exploration.StatusPending,
		).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			_ = tx.Rollback()
			return nil, nil
		}
		if err != nil {
			_ = tx.Rollback()
			return nil, fmt.Errorf("select pending exploration intent failed: %w", err)
		}
		res, err := tx.Exec(
			`UPDATE exploration_nodes SET status = ?, claimed_by = ?, result = '', updated_at = ?
			 WHERE id = ? AND project_id = ? AND conversation_id = ? AND kind = ? AND status = ?`,
			exploration.StatusClaimed, worker, now,
			id, projectID, conversationID, exploration.KindIntent, exploration.StatusPending,
		)
		if err != nil {
			_ = tx.Rollback()
			return nil, fmt.Errorf("claim exploration intent failed: %w", err)
		}
		affected, _ := res.RowsAffected()
		if affected != 1 {
			_ = tx.Rollback()
			continue
		}
		if err := tx.Commit(); err != nil {
			return nil, fmt.Errorf("commit exploration intent claim: %w", err)
		}
		return db.getExplorationNode(projectID, conversationID, id)
	}
	return nil, fmt.Errorf("exploration intent claim contention; retry")
}

// UpdateExplorationIntent records the outcome of a claimed intent, or releases
// it back to pending. The claiming worker must match the recorded claim.
func (db *DB) UpdateExplorationIntent(projectID, conversationID, nodeID, claimedBy, status, result string) (*exploration.Node, error) {
	projectID = strings.TrimSpace(projectID)
	conversationID = strings.TrimSpace(conversationID)
	nodeID = strings.TrimSpace(nodeID)
	if projectID == "" || conversationID == "" || nodeID == "" {
		return nil, fmt.Errorf("project id, conversation id and intent id are required")
	}
	claimedBy, err := exploration.ValidateIntentClaim(claimedBy)
	if err != nil {
		return nil, err
	}
	status, result, err = exploration.ValidateIntentOutcome(status, result)
	if err != nil {
		return nil, err
	}

	tx, err := db.Begin()
	if err != nil {
		return nil, fmt.Errorf("begin exploration intent update: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := validateConversationProjectTx(tx, projectID, conversationID); err != nil {
		return nil, err
	}
	var kind, currentStatus, currentWorker string
	err = tx.QueryRow(
		`SELECT kind, status, claimed_by FROM exploration_nodes
		 WHERE id = ? AND project_id = ? AND conversation_id = ?`,
		nodeID, projectID, conversationID,
	).Scan(&kind, &currentStatus, &currentWorker)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("exploration intent not found in current task graph")
	}
	if err != nil {
		return nil, fmt.Errorf("load exploration intent failed: %w", err)
	}
	if kind != exploration.KindIntent {
		return nil, fmt.Errorf("node is not an intent")
	}
	if currentStatus != exploration.StatusClaimed {
		return nil, fmt.Errorf("intent is not claimed (status %q)", currentStatus)
	}
	if currentWorker != claimedBy {
		return nil, fmt.Errorf("intent is claimed by a different worker")
	}
	now := time.Now().UTC()
	nextWorker := currentWorker
	if status == exploration.StatusPending {
		nextWorker = ""
	}
	res, err := tx.Exec(
		`UPDATE exploration_nodes SET status = ?, claimed_by = ?, result = ?, updated_at = ?
		 WHERE id = ? AND project_id = ? AND conversation_id = ? AND status = ?`,
		status, nextWorker, result, now, nodeID, projectID, conversationID, exploration.StatusClaimed,
	)
	if err != nil {
		return nil, fmt.Errorf("update exploration intent failed: %w", err)
	}
	if affected, _ := res.RowsAffected(); affected != 1 {
		return nil, fmt.Errorf("exploration intent changed concurrently")
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit exploration intent update: %w", err)
	}
	return db.getExplorationNode(projectID, conversationID, nodeID)
}

// GetExplorationGraph returns a bounded view of one task's exploration graph.
// Counts reflect the full task graph before truncation so callers can tell that
// the view was clipped.
func (db *DB) GetExplorationGraph(projectID, conversationID string, filter exploration.NodeFilter, maxNodes, maxEdges int) (*exploration.Graph, error) {
	projectID = strings.TrimSpace(projectID)
	conversationID = strings.TrimSpace(conversationID)
	if projectID == "" || conversationID == "" {
		return nil, fmt.Errorf("project id and conversation id are required")
	}
	if maxNodes <= 0 {
		maxNodes = 200
	}
	if maxNodes > exploration.MaxGraphNodes {
		maxNodes = exploration.MaxGraphNodes
	}
	if maxEdges <= 0 {
		maxEdges = 500
	}
	if maxEdges > exploration.MaxGraphEdges {
		maxEdges = exploration.MaxGraphEdges
	}
	filter.Kind = strings.ToLower(strings.TrimSpace(filter.Kind))
	if filter.Kind != "" && !exploration.IsValidKind(filter.Kind) {
		return nil, fmt.Errorf("kind must be one of goal, intent, fact, finding, hint")
	}
	filter.Status = strings.ToLower(strings.TrimSpace(filter.Status))
	if filter.Status != "" && !exploration.IsValidIntentStatus(filter.Status) {
		return nil, fmt.Errorf("status must be one of pending, claimed, completed, failed, cancelled")
	}

	graph := &exploration.Graph{
		ProjectID:      projectID,
		ConversationID: conversationID,
		Nodes:          make([]*exploration.Node, 0),
		Edges:          make([]*exploration.Edge, 0),
	}
	if err := db.QueryRow(
		`SELECT COUNT(*) FROM exploration_nodes WHERE project_id = ? AND conversation_id = ?`,
		projectID, conversationID,
	).Scan(&graph.NodeCount); err != nil {
		return nil, fmt.Errorf("count task exploration nodes failed: %w", err)
	}
	if err := db.QueryRow(
		`SELECT COUNT(*) FROM exploration_nodes
		 WHERE project_id = ? AND conversation_id = ? AND kind = ? AND status IN (?, ?)`,
		projectID, conversationID, exploration.KindIntent, exploration.StatusPending, exploration.StatusClaimed,
	).Scan(&graph.OpenIntents); err != nil {
		return nil, fmt.Errorf("count open exploration intents failed: %w", err)
	}
	if err := db.QueryRow(
		`SELECT COUNT(*) FROM exploration_edges e
		 WHERE e.project_id = ?
		   AND EXISTS (SELECT 1 FROM exploration_nodes n WHERE n.id = e.from_node_id AND n.project_id = e.project_id AND n.conversation_id = ?)
		   AND EXISTS (SELECT 1 FROM exploration_nodes n WHERE n.id = e.to_node_id AND n.project_id = e.project_id AND n.conversation_id = ?)`,
		projectID, conversationID, conversationID,
	).Scan(&graph.EdgeCount); err != nil {
		return nil, fmt.Errorf("count task exploration edges failed: %w", err)
	}

	query := `SELECT ` + explorationNodeColumns + ` FROM exploration_nodes WHERE project_id = ? AND conversation_id = ?`
	args := []interface{}{projectID, conversationID}
	if filter.Kind != "" {
		query += " AND kind = ?"
		args = append(args, filter.Kind)
	}
	if filter.Status != "" {
		query += " AND status = ?"
		args = append(args, filter.Status)
	}
	query += " ORDER BY created_at ASC, id ASC LIMIT ?"
	args = append(args, maxNodes)
	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("query exploration nodes failed: %w", err)
	}
	nodeIndex := make(map[string]*exploration.Node)
	for rows.Next() {
		node, scanErr := scanExplorationNode(rows)
		if scanErr != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("scan exploration node failed: %w", scanErr)
		}
		graph.Nodes = append(graph.Nodes, node)
		nodeIndex[node.ID] = node
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, fmt.Errorf("iterate exploration nodes failed: %w", err)
	}
	_ = rows.Close()
	if graph.NodeCount > len(graph.Nodes) {
		graph.Truncated = true
	}
	if len(graph.Nodes) == 0 {
		if graph.EdgeCount > maxEdges {
			graph.Truncated = true
		}
		return graph, nil
	}

	anchorRows, err := db.Query(
		`SELECT node_id, resource_type, resource_id FROM exploration_anchors
		 WHERE project_id = ? ORDER BY resource_type ASC, resource_id ASC`, projectID)
	if err != nil {
		return nil, fmt.Errorf("query exploration anchors failed: %w", err)
	}
	for anchorRows.Next() {
		var nodeID string
		var anchor exploration.Anchor
		if err := anchorRows.Scan(&nodeID, &anchor.ResourceType, &anchor.ResourceID); err != nil {
			_ = anchorRows.Close()
			return nil, fmt.Errorf("scan exploration anchor failed: %w", err)
		}
		if node, ok := nodeIndex[nodeID]; ok {
			node.Anchors = append(node.Anchors, anchor)
		}
	}
	if err := anchorRows.Err(); err != nil {
		_ = anchorRows.Close()
		return nil, fmt.Errorf("iterate exploration anchors failed: %w", err)
	}
	_ = anchorRows.Close()

	edgeRows, err := db.Query(
		`SELECT e.id, e.project_id, e.from_node_id, e.to_node_id, e.kind, e.label, e.created_at
		 FROM exploration_edges e
		 JOIN exploration_nodes f ON f.id = e.from_node_id AND f.project_id = e.project_id
		 JOIN exploration_nodes t ON t.id = e.to_node_id AND t.project_id = e.project_id
		 WHERE e.project_id = ? AND f.conversation_id = ? AND t.conversation_id = ?
		 ORDER BY e.created_at ASC, e.id ASC LIMIT ?`,
		projectID, conversationID, conversationID, maxEdges+1,
	)
	if err != nil {
		return nil, fmt.Errorf("query exploration edges failed: %w", err)
	}
	defer edgeRows.Close()
	for edgeRows.Next() {
		var e exploration.Edge
		if err := edgeRows.Scan(&e.ID, &e.ProjectID, &e.FromNodeID, &e.ToNodeID, &e.Kind, &e.Label, &e.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan exploration edge failed: %w", err)
		}
		if len(graph.Edges) >= maxEdges {
			graph.Truncated = true
			continue
		}
		if _, ok := nodeIndex[e.FromNodeID]; !ok {
			continue
		}
		if _, ok := nodeIndex[e.ToNodeID]; !ok {
			continue
		}
		graph.Edges = append(graph.Edges, &e)
	}
	if err := edgeRows.Err(); err != nil {
		return nil, fmt.Errorf("iterate exploration edges failed: %w", err)
	}
	return graph, nil
}

func (db *DB) getExplorationNode(projectID, conversationID, nodeID string) (*exploration.Node, error) {
	row := db.QueryRow(
		`SELECT `+explorationNodeColumns+` FROM exploration_nodes
		 WHERE id = ? AND project_id = ? AND conversation_id = ?`,
		nodeID, projectID, conversationID,
	)
	node, err := scanExplorationNode(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("load exploration node failed: %w", err)
	}
	rows, err := db.Query(
		`SELECT resource_type, resource_id FROM exploration_anchors
		 WHERE project_id = ? AND node_id = ? ORDER BY resource_type ASC, resource_id ASC`,
		projectID, nodeID,
	)
	if err != nil {
		return nil, fmt.Errorf("load exploration anchors failed: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var a exploration.Anchor
		if err := rows.Scan(&a.ResourceType, &a.ResourceID); err != nil {
			return nil, fmt.Errorf("scan exploration anchor failed: %w", err)
		}
		node.Anchors = append(node.Anchors, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate exploration anchors failed: %w", err)
	}
	return node, nil
}

type explorationScanner interface {
	Scan(dest ...interface{}) error
}

func scanExplorationNode(s explorationScanner) (*exploration.Node, error) {
	var node exploration.Node
	if err := s.Scan(
		&node.ID, &node.ProjectID, &node.ConversationID, &node.Kind, &node.Title, &node.Body,
		&node.Status, &node.ClaimedBy, &node.Result, &node.CreatedAt, &node.UpdatedAt,
	); err != nil {
		return nil, err
	}
	return &node, nil
}

func validateConversationProjectTx(tx *sql.Tx, projectID, conversationID string) error {
	var bound sql.NullString
	err := tx.QueryRow(`SELECT project_id FROM conversations WHERE id = ?`, conversationID).Scan(&bound)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("conversation not found")
	}
	if err != nil {
		return fmt.Errorf("load conversation project failed: %w", err)
	}
	if !bound.Valid || strings.TrimSpace(bound.String) != projectID {
		return fmt.Errorf("conversation is not bound to project %s", projectID)
	}
	return nil
}

func validateExplorationAnchorTx(tx *sql.Tx, projectID string, anchor exploration.Anchor) error {
	var query string
	switch anchor.ResourceType {
	case exploration.AnchorAsset:
		query = `SELECT 1 FROM assets WHERE id = ? AND project_id = ?`
	case exploration.AnchorFinding:
		query = `SELECT 1 FROM vulnerabilities WHERE id = ? AND project_id = ?`
	case exploration.AnchorSurface:
		query = `SELECT 1 FROM discovery_nodes WHERE id = ? AND project_id = ?`
	case exploration.AnchorFact:
		query = `SELECT 1 FROM project_facts WHERE id = ? AND project_id = ?`
	default:
		return fmt.Errorf("unsupported anchor resource_type %q", anchor.ResourceType)
	}
	var one int
	err := tx.QueryRow(query, anchor.ResourceID, projectID).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("anchor %s:%s not found in project", anchor.ResourceType, anchor.ResourceID)
	}
	if err != nil {
		return fmt.Errorf("validate exploration anchor failed: %w", err)
	}
	return nil
}
