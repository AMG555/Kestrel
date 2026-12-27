package database

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"kestrel/internal/exploration"

	"github.com/google/uuid"
)

const explorationNodeColumns = `id, project_id, conversation_id, kind, title, body, status, claimed_by, result, blocked_by_json, any_of_json, required_fact_keys_json, created_at, updated_at`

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
	if node.Kind == exploration.KindIntent {
		if err := validateExplorationPrerequisitesTx(tx, projectID, conversationID, node); err != nil {
			return nil, err
		}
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

	blockedByJSON, err := encodeExplorationStringList(node.BlockedBy)
	if err != nil {
		return nil, err
	}
	anyOfJSON, err := encodeExplorationStringList(node.AnyOf)
	if err != nil {
		return nil, err
	}
	requiredFactsJSON, err := encodeExplorationStringList(node.RequiredFactKeys)
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	node.ID = uuid.NewString()
	node.ProjectID = projectID
	node.ConversationID = conversationID
	node.CreatedAt = now
	node.UpdatedAt = now
	if _, err := tx.Exec(
		`INSERT INTO exploration_nodes (`+explorationNodeColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		node.ID, node.ProjectID, node.ConversationID, node.Kind, node.Title, node.Body,
		node.Status, node.ClaimedBy, node.Result, blockedByJSON, anyOfJSON, requiredFactsJSON,
		node.CreatedAt, node.UpdatedAt,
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

// ClaimExplorationIntent moves the oldest ready pending intent in the task
// graph to claimed, returning nil when no ready intent exists. A pending intent
// is ready only when all of its prerequisites are satisfied; blocked intents
// stay pending. See ClaimExplorationIntentOutcome for readiness counts and
// blocked reasons.
func (db *DB) ClaimExplorationIntent(projectID, conversationID, claimedBy string, lease ...time.Duration) (*exploration.Node, error) {
	outcome, err := db.ClaimExplorationIntentOutcome(projectID, conversationID, claimedBy, lease...)
	if err != nil || outcome == nil {
		return nil, err
	}
	return outcome.Intent, nil
}

// ClaimExplorationIntentOutcome atomically claims the oldest ready pending
// intent in the task graph. Readiness is evaluated inside the transaction from
// the full task graph and current project-fact states, so a pending intent with
// unsatisfied blocked_by, any_of or required_fact_keys prerequisites is never
// claimed. When no ready intent exists the outcome reports pending/ready/blocked
// counts and per-intent blocked reasons. On success the counts describe the
// queue before the selected intent moved to claimed.
func (db *DB) ClaimExplorationIntentOutcome(projectID, conversationID, claimedBy string, lease ...time.Duration) (*exploration.ClaimOutcome, error) {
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
		intents, err := loadExplorationIntentInputs(tx, projectID, conversationID)
		if err != nil {
			_ = tx.Rollback()
			return nil, err
		}
		facts, err := loadExplorationFactStates(tx, projectID)
		if err != nil {
			_ = tx.Rollback()
			return nil, err
		}
		evaluation := exploration.EvaluateIntents(intents, facts)
		pendingRows, err := tx.Query(
			`SELECT id FROM exploration_nodes
			 WHERE project_id = ? AND conversation_id = ? AND kind = ? AND status = ?
			 ORDER BY created_at ASC, id ASC`,
			projectID, conversationID, exploration.KindIntent, exploration.StatusPending,
		)
		if err != nil {
			_ = tx.Rollback()
			return nil, fmt.Errorf("select pending exploration intents failed: %w", err)
		}
		pendingIDs := make([]string, 0)
		selectedID := ""
		for pendingRows.Next() {
			var id string
			if scanErr := pendingRows.Scan(&id); scanErr != nil {
				_ = pendingRows.Close()
				_ = tx.Rollback()
				return nil, fmt.Errorf("scan pending exploration intent failed: %w", scanErr)
			}
			pendingIDs = append(pendingIDs, id)
			if selectedID == "" && evaluation.Intents[id].Ready {
				selectedID = id
			}
		}
		if err := pendingRows.Err(); err != nil {
			_ = pendingRows.Close()
			_ = tx.Rollback()
			return nil, fmt.Errorf("iterate pending exploration intents failed: %w", err)
		}
		_ = pendingRows.Close()

		outcome := &exploration.ClaimOutcome{Pending: len(pendingIDs)}
		for _, id := range pendingIDs {
			readiness := evaluation.Intents[id]
			switch {
			case readiness.Ready:
				outcome.Ready++
			case readiness.Blocked:
				outcome.Blocked++
			}
		}
		if selectedID == "" {
			blockedReasons := make(map[string][]string)
			for _, id := range pendingIDs {
				if readiness := evaluation.Intents[id]; readiness.Blocked && len(readiness.Reasons) > 0 {
					blockedReasons[id] = readiness.Reasons
				}
			}
			if len(blockedReasons) > 0 {
				outcome.BlockedReasons = blockedReasons
			}
			if err := tx.Commit(); err != nil {
				return nil, fmt.Errorf("commit exploration intent claim read: %w", err)
			}
			return outcome, nil
		}
		res, err := tx.Exec(
			`UPDATE exploration_nodes SET status = ?, claimed_by = ?, result = '', updated_at = ?
			 WHERE id = ? AND project_id = ? AND conversation_id = ? AND kind = ? AND status = ?`,
			exploration.StatusClaimed, worker, now,
			selectedID, projectID, conversationID, exploration.KindIntent, exploration.StatusPending,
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
		node, err := db.getExplorationNode(projectID, conversationID, selectedID)
		if err != nil {
			return nil, err
		}
		outcome.Intent = node
		return outcome, nil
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
		ProjectID:          projectID,
		ConversationID:     conversationID,
		Nodes:              make([]*exploration.Node, 0),
		Edges:              make([]*exploration.Edge, 0),
		ReadyIntents:       make([]string, 0),
		BlockedIntents:     make([]string, 0),
		InvalidatedIntents: make([]string, 0),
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

	// Readiness and invalidation are derived from the full task graph and
	// current project-fact states before any filter or read limit is applied, so
	// a filtered view cannot misreport a visible intent whose prerequisite is
	// hidden. Only returned intent nodes are listed in the derived fields.
	intents, err := loadExplorationIntentInputs(db, projectID, conversationID)
	if err != nil {
		return nil, err
	}
	facts, err := loadExplorationFactStates(db, projectID)
	if err != nil {
		return nil, err
	}
	evaluation := exploration.EvaluateIntents(intents, facts)
	for _, node := range graph.Nodes {
		if node.Kind != exploration.KindIntent {
			continue
		}
		readiness, ok := evaluation.Intents[node.ID]
		if !ok {
			continue
		}
		switch {
		case readiness.Ready:
			graph.ReadyIntents = append(graph.ReadyIntents, node.ID)
		case readiness.Blocked:
			graph.BlockedIntents = append(graph.BlockedIntents, node.ID)
			if len(readiness.Reasons) > 0 {
				if graph.IntentReasons == nil {
					graph.IntentReasons = make(map[string][]string)
				}
				graph.IntentReasons[node.ID] = readiness.Reasons
			}
		case readiness.Invalidated:
			graph.InvalidatedIntents = append(graph.InvalidatedIntents, node.ID)
			if len(readiness.Reasons) > 0 {
				if graph.IntentReasons == nil {
					graph.IntentReasons = make(map[string][]string)
				}
				graph.IntentReasons[node.ID] = readiness.Reasons
			}
		}
	}
	sort.Strings(graph.ReadyIntents)
	sort.Strings(graph.BlockedIntents)
	sort.Strings(graph.InvalidatedIntents)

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
	var blockedByJSON, anyOfJSON, requiredFactsJSON string
	if err := s.Scan(
		&node.ID, &node.ProjectID, &node.ConversationID, &node.Kind, &node.Title, &node.Body,
		&node.Status, &node.ClaimedBy, &node.Result, &blockedByJSON, &anyOfJSON, &requiredFactsJSON,
		&node.CreatedAt, &node.UpdatedAt,
	); err != nil {
		return nil, err
	}
	blockedBy, err := decodeExplorationStringList(blockedByJSON)
	if err != nil {
		return nil, fmt.Errorf("decode blocked_by prerequisites: %w", err)
	}
	anyOf, err := decodeExplorationStringList(anyOfJSON)
	if err != nil {
		return nil, fmt.Errorf("decode any_of prerequisites: %w", err)
	}
	requiredFacts, err := decodeExplorationStringList(requiredFactsJSON)
	if err != nil {
		return nil, fmt.Errorf("decode required_fact_keys prerequisites: %w", err)
	}
	node.BlockedBy = blockedBy
	node.AnyOf = anyOf
	node.RequiredFactKeys = requiredFacts
	return &node, nil
}

type explorationQueryer interface {
	Query(query string, args ...interface{}) (*sql.Rows, error)
}

func encodeExplorationStringList(items []string) (string, error) {
	if len(items) == 0 {
		return "[]", nil
	}
	raw, err := json.Marshal(items)
	if err != nil {
		return "", fmt.Errorf("encode exploration prerequisites failed: %w", err)
	}
	return string(raw), nil
}

func decodeExplorationStringList(raw string) ([]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "null" {
		return nil, nil
	}
	var items []string
	if err := json.Unmarshal([]byte(raw), &items); err != nil {
		return nil, err
	}
	if len(items) == 0 {
		return nil, nil
	}
	return items, nil
}

func loadExplorationIntentInputs(q explorationQueryer, projectID, conversationID string) ([]exploration.IntentInput, error) {
	rows, err := q.Query(
		`SELECT id, status, blocked_by_json, any_of_json, required_fact_keys_json
		 FROM exploration_nodes
		 WHERE project_id = ? AND conversation_id = ? AND kind = ?
		 ORDER BY created_at ASC, id ASC`,
		projectID, conversationID, exploration.KindIntent,
	)
	if err != nil {
		return nil, fmt.Errorf("query exploration intent prerequisites failed: %w", err)
	}
	defer rows.Close()
	inputs := make([]exploration.IntentInput, 0)
	for rows.Next() {
		var in exploration.IntentInput
		var blockedByJSON, anyOfJSON, requiredFactsJSON string
		if err := rows.Scan(&in.ID, &in.Status, &blockedByJSON, &anyOfJSON, &requiredFactsJSON); err != nil {
			return nil, fmt.Errorf("scan exploration intent prerequisites failed: %w", err)
		}
		if in.BlockedBy, err = decodeExplorationStringList(blockedByJSON); err != nil {
			return nil, fmt.Errorf("decode blocked_by prerequisites for %s: %w", in.ID, err)
		}
		if in.AnyOf, err = decodeExplorationStringList(anyOfJSON); err != nil {
			return nil, fmt.Errorf("decode any_of prerequisites for %s: %w", in.ID, err)
		}
		if in.RequiredFactKeys, err = decodeExplorationStringList(requiredFactsJSON); err != nil {
			return nil, fmt.Errorf("decode required_fact_keys prerequisites for %s: %w", in.ID, err)
		}
		inputs = append(inputs, in)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate exploration intent prerequisites failed: %w", err)
	}
	return inputs, nil
}

func loadExplorationFactStates(q explorationQueryer, projectID string) (map[string]string, error) {
	rows, err := q.Query(`SELECT fact_key, confidence FROM project_facts WHERE project_id = ?`, projectID)
	if err != nil {
		return nil, fmt.Errorf("query project fact states failed: %w", err)
	}
	defer rows.Close()
	facts := make(map[string]string)
	for rows.Next() {
		var key, confidence string
		if err := rows.Scan(&key, &confidence); err != nil {
			return nil, fmt.Errorf("scan project fact state failed: %w", err)
		}
		if strings.EqualFold(strings.TrimSpace(confidence), "deprecated") {
			facts[strings.TrimSpace(key)] = exploration.FactDeprecated
		} else {
			facts[strings.TrimSpace(key)] = exploration.FactActive
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate project fact states failed: %w", err)
	}
	return facts, nil
}

func validateExplorationPrerequisitesTx(tx *sql.Tx, projectID, conversationID string, node *exploration.Node) error {
	for _, group := range []struct {
		field string
		refs  []string
	}{
		{"blocked_by", node.BlockedBy},
		{"any_of", node.AnyOf},
	} {
		for _, refID := range group.refs {
			var kind, convID string
			err := tx.QueryRow(
				`SELECT kind, conversation_id FROM exploration_nodes WHERE id = ? AND project_id = ?`,
				refID, projectID,
			).Scan(&kind, &convID)
			if errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("%s: intent %s not found in current task graph", group.field, refID)
			}
			if err != nil {
				return fmt.Errorf("load %s prerequisite failed: %w", group.field, err)
			}
			if convID != conversationID {
				return fmt.Errorf("%s: intent %s belongs to a different task graph", group.field, refID)
			}
			if kind != exploration.KindIntent {
				return fmt.Errorf("%s: node %s is not an intent", group.field, refID)
			}
		}
	}
	for _, key := range node.RequiredFactKeys {
		var one int
		err := tx.QueryRow(
			`SELECT 1 FROM project_facts WHERE project_id = ? AND fact_key = ?`,
			projectID, key,
		).Scan(&one)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("required_fact_keys: fact %s not found in project", key)
		}
		if err != nil {
			return fmt.Errorf("load required_fact_keys prerequisite failed: %w", err)
		}
	}
	return nil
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
