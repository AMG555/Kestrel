package database

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"kestrel/internal/discovery"

	"github.com/google/uuid"
)

const (
	defaultDiscoveryNodeLimit = 200
	maxDiscoveryNodeLimit     = 2000
	defaultDiscoveryEdgeLimit = 500
	maxDiscoveryEdgeLimit     = 5000
	defaultDiscoveryRunLimit  = 20
	maxDiscoveryRunLimit      = 100
)

// SaveDiscoveryResult persists one bounded crawl run and upserts its discovered
// nodes and edges into the project exploration graph in a single transaction.
// Nodes are keyed by (project_id, node_key) and edges by
// (project_id, from_node_id, to_node_id, kind), so re-crawling the same surface
// updates existing rows instead of duplicating them. The returned Run and
// Result slices carry assigned IDs and timestamps.
func (db *DB) SaveDiscoveryResult(projectID, conversationID string, result *discovery.Result) (*discovery.Run, error) {
	projectID = strings.TrimSpace(projectID)
	if projectID == "" {
		return nil, fmt.Errorf("project id is required")
	}
	if result == nil {
		return nil, fmt.Errorf("discovery result is nil")
	}
	now := time.Now().UTC()
	run := &discovery.Run{
		ID:                 uuid.New().String(),
		ProjectID:          projectID,
		ConversationID:     strings.TrimSpace(conversationID),
		Seeds:              append([]string(nil), result.Seeds...),
		StartedAt:          result.StartedAt.UTC(),
		FinishedAt:         result.FinishedAt.UTC(),
		PagesFetched:       result.PagesFetched,
		NodesSeen:          len(result.Nodes),
		EdgesSeen:          len(result.Edges),
		SkippedOutOfScope:  result.SkippedOutOfScope,
		SkippedUnsafe:      result.SkippedUnsafe,
		SkippedDepth:       result.SkippedDepth,
		SkippedPageLimit:   result.SkippedPageLimit,
		ErrorCount:         result.ErrorCount,
		Errors:             append([]string(nil), result.Errors...),
		Truncated:          result.Truncated,
		MaxPages:           result.MaxPages,
		MaxDepth:           result.MaxDepth,
		MaxBodyBytes:       result.MaxBodyBytes,
		TimeoutSeconds:     result.TimeoutSeconds,
		MaxDurationSeconds: result.MaxDuration,
		AllowPrivate:       result.AllowPrivate,
	}
	if run.StartedAt.IsZero() {
		run.StartedAt = now
	}
	if run.FinishedAt.IsZero() {
		run.FinishedAt = now
	}
	if run.Seeds == nil {
		run.Seeds = []string{}
	}
	if run.Errors == nil {
		run.Errors = []string{}
	}
	seedsJSON, err := json.Marshal(run.Seeds)
	if err != nil {
		return nil, fmt.Errorf("encode discovery seeds: %w", err)
	}
	errorsJSON, err := json.Marshal(run.Errors)
	if err != nil {
		return nil, fmt.Errorf("encode discovery errors: %w", err)
	}

	tx, err := db.Begin()
	if err != nil {
		return nil, fmt.Errorf("begin discovery save: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.Exec(
		`INSERT INTO discovery_runs
			(id, project_id, conversation_id, seeds_json, started_at, finished_at,
			 pages_fetched, nodes_seen, edges_seen, skipped_out_of_scope, skipped_unsafe,
			 skipped_depth, skipped_page_limit, error_count, errors_json, truncated,
			 max_pages, max_depth, max_body_bytes, timeout_seconds, max_duration_seconds, allow_private)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		run.ID, run.ProjectID, run.ConversationID, string(seedsJSON), run.StartedAt, run.FinishedAt,
		run.PagesFetched, run.NodesSeen, run.EdgesSeen, run.SkippedOutOfScope, run.SkippedUnsafe,
		run.SkippedDepth, run.SkippedPageLimit, run.ErrorCount, string(errorsJSON), boolToInt(run.Truncated),
		run.MaxPages, run.MaxDepth, run.MaxBodyBytes, run.TimeoutSeconds, run.MaxDurationSeconds, boolToInt(run.AllowPrivate),
	); err != nil {
		return nil, fmt.Errorf("save discovery run failed: %w", err)
	}

	type existingNode struct {
		id         string
		firstRunID string
		createdAt  time.Time
	}
	existingNodes := make(map[string]existingNode)
	nodeIDs := make(map[string]string)
	rows, err := tx.Query(`SELECT node_key, id, COALESCE(first_run_id,''), created_at FROM discovery_nodes WHERE project_id = ?`, projectID)
	if err != nil {
		return nil, fmt.Errorf("load existing discovery nodes failed: %w", err)
	}
	for rows.Next() {
		var key string
		var existing existingNode
		if err := rows.Scan(&key, &existing.id, &existing.firstRunID, &existing.createdAt); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("scan existing discovery node failed: %w", err)
		}
		existingNodes[key] = existing
		nodeIDs[key] = existing.id
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, fmt.Errorf("iterate existing discovery nodes failed: %w", err)
	}
	_ = rows.Close()

	for _, node := range result.Nodes {
		if node == nil {
			continue
		}
		if err := validateDiscoveryNode(node); err != nil {
			return nil, err
		}
		attrsJSON := "{}"
		if len(node.Attributes) > 0 {
			encoded, err := json.Marshal(node.Attributes)
			if err != nil {
				return nil, fmt.Errorf("encode attributes for %s: %w", node.NodeKey, err)
			}
			attrsJSON = string(encoded)
		}
		existing, exists := existingNodes[node.NodeKey]
		var nodeID string
		if !exists {
			nodeID = uuid.New().String()
			if _, err := tx.Exec(
				`INSERT INTO discovery_nodes
					(id, project_id, node_key, kind, url, host, method, status_code, content_type, title,
					 depth, discovered_from, attributes_json, first_run_id, last_run_id, created_at, updated_at)
				 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				nodeID, projectID, node.NodeKey, node.Kind, node.URL, node.Host, node.Method,
				node.StatusCode, node.ContentType, node.Title, node.Depth, node.DiscoveredFrom,
				attrsJSON, run.ID, run.ID, now, now,
			); err != nil {
				return nil, fmt.Errorf("insert discovery node %s failed: %w", node.NodeKey, err)
			}
		} else {
			nodeID = existing.id
			if _, err := tx.Exec(
				`UPDATE discovery_nodes SET
					kind = ?, url = ?,
					host = CASE WHEN ? != '' THEN ? ELSE host END,
					method = CASE WHEN ? != '' THEN ? ELSE method END,
					status_code = CASE WHEN ? != 0 THEN ? ELSE status_code END,
					content_type = CASE WHEN ? != '' THEN ? ELSE content_type END,
					title = CASE WHEN ? != '' THEN ? ELSE title END,
					depth = MIN(depth, ?),
					discovered_from = CASE WHEN discovered_from = '' THEN ? ELSE discovered_from END,
					attributes_json = CASE WHEN ? != '{}' THEN ? ELSE attributes_json END,
					last_run_id = ?, updated_at = ?
				 WHERE id = ? AND project_id = ?`,
				node.Kind, node.URL,
				node.Host, node.Host,
				node.Method, node.Method,
				node.StatusCode, node.StatusCode,
				node.ContentType, node.ContentType,
				node.Title, node.Title,
				node.Depth,
				node.DiscoveredFrom,
				attrsJSON, attrsJSON,
				run.ID, now,
				nodeID, projectID,
			); err != nil {
				return nil, fmt.Errorf("update discovery node %s failed: %w", node.NodeKey, err)
			}
		}
		node.ID = nodeID
		node.ProjectID = projectID
		node.FirstRunID = run.ID
		node.LastRunID = run.ID
		node.CreatedAt = now
		node.UpdatedAt = now
		if exists {
			if existing.firstRunID != "" {
				node.FirstRunID = existing.firstRunID
			}
			if !existing.createdAt.IsZero() {
				node.CreatedAt = existing.createdAt
			}
		}
		existingNodes[node.NodeKey] = existingNode{id: nodeID, firstRunID: node.FirstRunID, createdAt: node.CreatedAt}
		nodeIDs[node.NodeKey] = nodeID
	}

	type existingEdge struct {
		id        string
		createdAt time.Time
	}
	validNodeIDs := make(map[string]bool, len(nodeIDs))
	for _, id := range nodeIDs {
		validNodeIDs[id] = true
	}
	existingEdges := make(map[string]existingEdge)
	edgeRows, err := tx.Query(`SELECT from_node_id, to_node_id, kind, id, created_at FROM discovery_edges WHERE project_id = ?`, projectID)
	if err != nil {
		return nil, fmt.Errorf("load existing discovery edges failed: %w", err)
	}
	for edgeRows.Next() {
		var fromID, toID, kind string
		var existing existingEdge
		if err := edgeRows.Scan(&fromID, &toID, &kind, &existing.id, &existing.createdAt); err != nil {
			_ = edgeRows.Close()
			return nil, fmt.Errorf("scan existing discovery edge failed: %w", err)
		}
		existingEdges[fromID+"\x00"+toID+"\x00"+kind] = existing
	}
	if err := edgeRows.Err(); err != nil {
		_ = edgeRows.Close()
		return nil, fmt.Errorf("iterate existing discovery edges failed: %w", err)
	}
	_ = edgeRows.Close()

	for _, edge := range result.Edges {
		if edge == nil {
			continue
		}
		fromID := strings.TrimSpace(edge.FromNodeID)
		if fromID == "" {
			fromID = nodeIDs[edge.FromKey]
		}
		toID := strings.TrimSpace(edge.ToNodeID)
		if toID == "" {
			toID = nodeIDs[edge.ToKey]
		}
		if fromID == "" || toID == "" || !validNodeIDs[fromID] || !validNodeIDs[toID] {
			return nil, fmt.Errorf("discovery edge %q -> %q (%s) references an unknown node in this project", edge.FromKey, edge.ToKey, edge.Kind)
		}
		if strings.TrimSpace(edge.Kind) == "" {
			return nil, fmt.Errorf("discovery edge is missing kind")
		}
		key := fromID + "\x00" + toID + "\x00" + edge.Kind
		if existing, exists := existingEdges[key]; exists {
			edgeID := existing.id
			edge.ID = edgeID
			if _, err := tx.Exec(
				`UPDATE discovery_edges SET label = CASE WHEN ? != '' THEN ? ELSE label END, updated_at = ?
				 WHERE id = ? AND project_id = ?`,
				edge.Label, edge.Label, now, edgeID, projectID,
			); err != nil {
				return nil, fmt.Errorf("update discovery edge failed: %w", err)
			}
		} else {
			edgeID := uuid.New().String()
			edge.ID = edgeID
			if _, err := tx.Exec(
				`INSERT INTO discovery_edges
					(id, project_id, from_node_id, to_node_id, kind, label, created_at, updated_at)
				 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
				edgeID, projectID, fromID, toID, edge.Kind, edge.Label, now, now,
			); err != nil {
				return nil, fmt.Errorf("insert discovery edge failed: %w", err)
			}
			existingEdges[key] = existingEdge{id: edgeID, createdAt: now}
		}
		edge.ProjectID = projectID
		edge.FromNodeID = fromID
		edge.ToNodeID = toID
		edge.CreatedAt = now
		edge.UpdatedAt = now
		if existing, exists := existingEdges[key]; exists && !existing.createdAt.IsZero() {
			edge.CreatedAt = existing.createdAt
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit discovery save: %w", err)
	}
	return run, nil
}

func validateDiscoveryNode(node *discovery.Node) error {
	if strings.TrimSpace(node.NodeKey) == "" {
		return fmt.Errorf("discovery node is missing node_key")
	}
	if strings.TrimSpace(node.Kind) == "" {
		return fmt.Errorf("discovery node %s is missing kind", node.NodeKey)
	}
	if strings.TrimSpace(node.URL) == "" {
		return fmt.Errorf("discovery node %s is missing url", node.NodeKey)
	}
	return nil
}

// ListDiscoveryNodes returns a project's graph nodes in deterministic order,
// optionally filtered by kind, host, HTTP method or a substring query over URL,
// title and host. It returns at most limit rows and reports whether more rows
// exist beyond the limit.
func (db *DB) ListDiscoveryNodes(projectID string, filter discovery.NodeFilter, limit int) ([]*discovery.Node, bool, error) {
	projectID = strings.TrimSpace(projectID)
	if projectID == "" {
		return nil, false, fmt.Errorf("project id is required")
	}
	limit = clampDiscoveryLimit(limit, defaultDiscoveryNodeLimit, maxDiscoveryNodeLimit)
	query := `SELECT id, project_id, node_key, kind, url, COALESCE(host,''), COALESCE(method,''),
	                 status_code, COALESCE(content_type,''), COALESCE(title,''), depth,
	                 COALESCE(discovered_from,''), COALESCE(attributes_json,'{}'),
	                 COALESCE(first_run_id,''), COALESCE(last_run_id,''), created_at, updated_at
	          FROM discovery_nodes WHERE project_id = ?`
	args := []interface{}{projectID}
	if v := strings.TrimSpace(filter.Kind); v != "" {
		query += " AND kind = ?"
		args = append(args, v)
	}
	if v := strings.ToLower(strings.TrimSpace(filter.Host)); v != "" {
		query += " AND host = ?"
		args = append(args, v)
	}
	if v := strings.ToUpper(strings.TrimSpace(filter.Method)); v != "" {
		query += " AND method = ?"
		args = append(args, v)
	}
	if v := strings.TrimSpace(filter.Query); v != "" {
		pattern := "%" + escapeLikePattern(strings.ToLower(v)) + "%"
		query += " AND (LOWER(url) LIKE ? ESCAPE '\\' OR LOWER(title) LIKE ? ESCAPE '\\' OR LOWER(host) LIKE ? ESCAPE '\\' OR LOWER(method) LIKE ? ESCAPE '\\')"
		args = append(args, pattern, pattern, pattern, pattern)
	}
	query += " ORDER BY LOWER(kind) ASC, LOWER(url) ASC, node_key ASC LIMIT ?"
	args = append(args, limit+1)

	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, false, fmt.Errorf("query discovery nodes failed: %w", err)
	}
	defer rows.Close()

	out := make([]*discovery.Node, 0)
	truncated := false
	for rows.Next() {
		node, err := scanDiscoveryNode(rows)
		if err != nil {
			return nil, false, err
		}
		if len(out) >= limit {
			truncated = true
			continue
		}
		out = append(out, node)
	}
	if err := rows.Err(); err != nil {
		return nil, false, fmt.Errorf("iterate discovery nodes failed: %w", err)
	}
	return out, truncated, nil
}

type discoveryNodeScanner interface {
	Scan(dest ...interface{}) error
}

func scanDiscoveryNode(scanner discoveryNodeScanner) (*discovery.Node, error) {
	var node discovery.Node
	var attributesJSON string
	if err := scanner.Scan(
		&node.ID, &node.ProjectID, &node.NodeKey, &node.Kind, &node.URL, &node.Host, &node.Method,
		&node.StatusCode, &node.ContentType, &node.Title, &node.Depth,
		&node.DiscoveredFrom, &attributesJSON, &node.FirstRunID, &node.LastRunID,
		&node.CreatedAt, &node.UpdatedAt,
	); err != nil {
		return nil, fmt.Errorf("scan discovery node failed: %w", err)
	}
	if strings.TrimSpace(attributesJSON) != "" && attributesJSON != "{}" {
		if err := json.Unmarshal([]byte(attributesJSON), &node.Attributes); err != nil {
			return nil, fmt.Errorf("decode attributes for discovery node %s: %w", node.NodeKey, err)
		}
	}
	return &node, nil
}

// ListDiscoveryEdges returns a project's graph edges in deterministic order,
// resolving endpoint node keys for display. It returns at most limit rows and
// reports whether more rows exist beyond the limit.
func (db *DB) ListDiscoveryEdges(projectID string, limit int) ([]*discovery.Edge, bool, error) {
	projectID = strings.TrimSpace(projectID)
	if projectID == "" {
		return nil, false, fmt.Errorf("project id is required")
	}
	limit = clampDiscoveryLimit(limit, defaultDiscoveryEdgeLimit, maxDiscoveryEdgeLimit)
	rows, err := db.Query(
		`SELECT e.id, e.project_id, e.from_node_id, e.to_node_id, COALESCE(fn.node_key,''), COALESCE(tn.node_key,''),
		        e.kind, COALESCE(e.label,''), e.created_at, e.updated_at
		 FROM discovery_edges e
		 LEFT JOIN discovery_nodes fn ON fn.id = e.from_node_id
		 LEFT JOIN discovery_nodes tn ON tn.id = e.to_node_id
		 WHERE e.project_id = ?
		 ORDER BY e.kind ASC, COALESCE(fn.node_key,'') ASC, COALESCE(tn.node_key,'') ASC, e.id ASC
		 LIMIT ?`,
		projectID, limit+1,
	)
	if err != nil {
		return nil, false, fmt.Errorf("query discovery edges failed: %w", err)
	}
	defer rows.Close()

	out := make([]*discovery.Edge, 0)
	truncated := false
	for rows.Next() {
		var edge discovery.Edge
		if err := rows.Scan(
			&edge.ID, &edge.ProjectID, &edge.FromNodeID, &edge.ToNodeID, &edge.FromKey, &edge.ToKey,
			&edge.Kind, &edge.Label, &edge.CreatedAt, &edge.UpdatedAt,
		); err != nil {
			return nil, false, fmt.Errorf("scan discovery edge failed: %w", err)
		}
		if len(out) >= limit {
			truncated = true
			continue
		}
		out = append(out, &edge)
	}
	if err := rows.Err(); err != nil {
		return nil, false, fmt.Errorf("iterate discovery edges failed: %w", err)
	}
	return out, truncated, nil
}

// GetDiscoveryGraph returns a bounded view of a project's exploration graph
// plus its latest crawl run. Nodes and edges are omitted beyond the requested
// limits and Truncated is set when anything was left out.
func (db *DB) GetDiscoveryGraph(projectID string, maxNodes, maxEdges int) (*discovery.Graph, error) {
	projectID = strings.TrimSpace(projectID)
	if projectID == "" {
		return nil, fmt.Errorf("project id is required")
	}
	nodes, nodesTruncated, err := db.ListDiscoveryNodes(projectID, discovery.NodeFilter{}, maxNodes)
	if err != nil {
		return nil, err
	}
	edges, edgesTruncated, err := db.ListDiscoveryEdges(projectID, maxEdges)
	if err != nil {
		return nil, err
	}
	latest, err := db.GetLatestDiscoveryRun(projectID)
	if err != nil {
		return nil, err
	}
	return &discovery.Graph{
		ProjectID: projectID,
		Nodes:     nodes,
		Edges:     edges,
		NodeCount: len(nodes),
		EdgeCount: len(edges),
		Truncated: nodesTruncated || edgesTruncated,
		LatestRun: latest,
	}, nil
}

// GetLatestDiscoveryRun returns the most recent crawl run for a project, or
// nil when the project has no discovery runs.
func (db *DB) GetLatestDiscoveryRun(projectID string) (*discovery.Run, error) {
	projectID = strings.TrimSpace(projectID)
	if projectID == "" {
		return nil, fmt.Errorf("project id is required")
	}
	row := db.QueryRow(
		`SELECT id, project_id, COALESCE(conversation_id,''), COALESCE(seeds_json,'[]'), started_at, finished_at,
		        pages_fetched, nodes_seen, edges_seen, skipped_out_of_scope, skipped_unsafe,
		        skipped_depth, skipped_page_limit, error_count, COALESCE(errors_json,'[]'), truncated,
		        max_pages, max_depth, max_body_bytes, timeout_seconds, max_duration_seconds, allow_private
		 FROM discovery_runs WHERE project_id = ?
		 ORDER BY finished_at DESC, id DESC LIMIT 1`,
		projectID,
	)
	run, err := scanDiscoveryRun(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return run, nil
}

// ListDiscoveryRuns returns a project's crawl runs newest first.
func (db *DB) ListDiscoveryRuns(projectID string, limit int) ([]*discovery.Run, error) {
	projectID = strings.TrimSpace(projectID)
	if projectID == "" {
		return nil, fmt.Errorf("project id is required")
	}
	limit = clampDiscoveryLimit(limit, defaultDiscoveryRunLimit, maxDiscoveryRunLimit)
	rows, err := db.Query(
		`SELECT id, project_id, COALESCE(conversation_id,''), COALESCE(seeds_json,'[]'), started_at, finished_at,
		        pages_fetched, nodes_seen, edges_seen, skipped_out_of_scope, skipped_unsafe,
		        skipped_depth, skipped_page_limit, error_count, COALESCE(errors_json,'[]'), truncated,
		        max_pages, max_depth, max_body_bytes, timeout_seconds, max_duration_seconds, allow_private
		 FROM discovery_runs WHERE project_id = ?
		 ORDER BY finished_at DESC, id DESC LIMIT ?`,
		projectID, limit,
	)
	if err != nil {
		return nil, fmt.Errorf("query discovery runs failed: %w", err)
	}
	defer rows.Close()
	out := make([]*discovery.Run, 0)
	for rows.Next() {
		run, err := scanDiscoveryRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, run)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate discovery runs failed: %w", err)
	}
	return out, nil
}

func scanDiscoveryRun(scanner discoveryNodeScanner) (*discovery.Run, error) {
	var run discovery.Run
	var seedsJSON, errorsJSON string
	var truncated, allowPrivate int
	if err := scanner.Scan(
		&run.ID, &run.ProjectID, &run.ConversationID, &seedsJSON, &run.StartedAt, &run.FinishedAt,
		&run.PagesFetched, &run.NodesSeen, &run.EdgesSeen, &run.SkippedOutOfScope, &run.SkippedUnsafe,
		&run.SkippedDepth, &run.SkippedPageLimit, &run.ErrorCount, &errorsJSON, &truncated,
		&run.MaxPages, &run.MaxDepth, &run.MaxBodyBytes, &run.TimeoutSeconds, &run.MaxDurationSeconds, &allowPrivate,
	); err != nil {
		return nil, err
	}
	run.Truncated = truncated != 0
	run.AllowPrivate = allowPrivate != 0
	run.Seeds = []string{}
	if strings.TrimSpace(seedsJSON) != "" {
		if err := json.Unmarshal([]byte(seedsJSON), &run.Seeds); err != nil {
			return nil, fmt.Errorf("decode seeds for discovery run %s: %w", run.ID, err)
		}
	}
	run.Errors = []string{}
	if strings.TrimSpace(errorsJSON) != "" {
		if err := json.Unmarshal([]byte(errorsJSON), &run.Errors); err != nil {
			return nil, fmt.Errorf("decode errors for discovery run %s: %w", run.ID, err)
		}
	}
	return &run, nil
}

func clampDiscoveryLimit(limit, def, max int) int {
	if limit <= 0 {
		return def
	}
	if limit > max {
		return max
	}
	return limit
}

func escapeLikePattern(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}
