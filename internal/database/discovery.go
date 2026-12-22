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
	for _, node := range result.Nodes {
		if node == nil {
			continue
		}
		if err := validateDiscoveryNode(node); err != nil {
			return nil, err
		}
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

	// Load only the existing nodes this result references instead of scanning
	// the whole project graph on every save. A growing graph would otherwise
	// make each crawl batch progressively slower.
	nodeKeys := make([]string, 0, len(result.Nodes))
	seenNodeKeys := make(map[string]bool, len(result.Nodes))
	for _, node := range result.Nodes {
		if node == nil || seenNodeKeys[node.NodeKey] {
			continue
		}
		seenNodeKeys[node.NodeKey] = true
		nodeKeys = append(nodeKeys, node.NodeKey)
	}
	const nodeKeyChunk = 400
	for start := 0; start < len(nodeKeys); start += nodeKeyChunk {
		end := start + nodeKeyChunk
		if end > len(nodeKeys) {
			end = len(nodeKeys)
		}
		chunk := nodeKeys[start:end]
		args := make([]interface{}, 0, len(chunk)+1)
		args = append(args, projectID)
		placeholders := make([]string, len(chunk))
		for i, key := range chunk {
			placeholders[i] = "?"
			args = append(args, key)
		}
		rows, err := tx.Query(
			`SELECT node_key, id, COALESCE(first_run_id,''), created_at FROM discovery_nodes WHERE project_id = ? AND node_key IN (`+strings.Join(placeholders, ",")+`)`,
			args...,
		)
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
	}

	insertNodeStmt, err := tx.Prepare(`INSERT INTO discovery_nodes
		(id, project_id, node_key, kind, url, host, method, status_code, content_type, title,
		 depth, discovered_from, attributes_json, first_run_id, last_run_id, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return nil, fmt.Errorf("prepare discovery node insert failed: %w", err)
	}
	defer insertNodeStmt.Close()
	updateNodeStmt, err := tx.Prepare(`UPDATE discovery_nodes SET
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
		WHERE id = ? AND project_id = ?`)
	if err != nil {
		return nil, fmt.Errorf("prepare discovery node update failed: %w", err)
	}
	defer updateNodeStmt.Close()

	knownNodeIDs := make(map[string]bool, len(nodeIDs))
	for _, id := range nodeIDs {
		knownNodeIDs[id] = true
	}

	for _, node := range result.Nodes {
		if node == nil {
			continue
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
			if _, err := insertNodeStmt.Exec(
				nodeID, projectID, node.NodeKey, node.Kind, node.URL, node.Host, node.Method,
				node.StatusCode, node.ContentType, node.Title, node.Depth, node.DiscoveredFrom,
				attrsJSON, run.ID, run.ID, now, now,
			); err != nil {
				return nil, fmt.Errorf("insert discovery node %s failed: %w", node.NodeKey, err)
			}
		} else {
			nodeID = existing.id
			if _, err := updateNodeStmt.Exec(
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
		knownNodeIDs[nodeID] = true
	}

	// resolveNodeID resolves an edge endpoint without loading the full graph:
	// direct IDs are verified on demand and keys fall back to a targeted lookup
	// for nodes persisted by an earlier run.
	resolveNodeID := func(rawID, rawKey string) (string, error) {
		id := strings.TrimSpace(rawID)
		if id != "" {
			if knownNodeIDs[id] {
				return id, nil
			}
			var exists int
			err := tx.QueryRow(`SELECT 1 FROM discovery_nodes WHERE id = ? AND project_id = ?`, id, projectID).Scan(&exists)
			if errors.Is(err, sql.ErrNoRows) {
				return "", nil
			}
			if err != nil {
				return "", fmt.Errorf("lookup discovery node id %s failed: %w", id, err)
			}
			knownNodeIDs[id] = true
			return id, nil
		}
		key := strings.TrimSpace(rawKey)
		if key == "" {
			return "", nil
		}
		if id := nodeIDs[key]; id != "" {
			return id, nil
		}
		var existingID string
		err := tx.QueryRow(`SELECT id FROM discovery_nodes WHERE project_id = ? AND node_key = ?`, projectID, key).Scan(&existingID)
		if errors.Is(err, sql.ErrNoRows) {
			return "", nil
		}
		if err != nil {
			return "", fmt.Errorf("lookup discovery node %s failed: %w", key, err)
		}
		nodeIDs[key] = existingID
		knownNodeIDs[existingID] = true
		return existingID, nil
	}

	type incomingEdge struct {
		edge   *discovery.Edge
		fromID string
		toID   string
		key    string
	}
	type edgeTriple struct {
		fromID string
		toID   string
		kind   string
	}
	incomingEdges := make([]incomingEdge, 0, len(result.Edges))
	triples := make([]edgeTriple, 0, len(result.Edges))
	seenTriples := make(map[string]bool, len(result.Edges))
	for _, edge := range result.Edges {
		if edge == nil {
			continue
		}
		fromID, err := resolveNodeID(edge.FromNodeID, edge.FromKey)
		if err != nil {
			return nil, err
		}
		toID, err := resolveNodeID(edge.ToNodeID, edge.ToKey)
		if err != nil {
			return nil, err
		}
		if fromID == "" || toID == "" || !knownNodeIDs[fromID] || !knownNodeIDs[toID] {
			return nil, fmt.Errorf("discovery edge %q -> %q (%s) references an unknown node in this project", edge.FromKey, edge.ToKey, edge.Kind)
		}
		if strings.TrimSpace(edge.Kind) == "" {
			return nil, fmt.Errorf("discovery edge is missing kind")
		}
		key := fromID + "\x00" + toID + "\x00" + edge.Kind
		incomingEdges = append(incomingEdges, incomingEdge{edge: edge, fromID: fromID, toID: toID, key: key})
		if !seenTriples[key] {
			seenTriples[key] = true
			triples = append(triples, edgeTriple{fromID: fromID, toID: toID, kind: edge.Kind})
		}
	}

	type existingEdge struct {
		id        string
		createdAt time.Time
	}
	existingEdges := make(map[string]existingEdge)
	if len(triples) > 0 {
		// Resolve existing edges through a temp table join so SQLite can use the
		// unique (project_id, from_node_id, to_node_id, kind) index for each
		// probe, instead of scanning a growing project edge set per batch.
		if _, err := tx.Exec(`DROP TABLE IF EXISTS temp._kestrel_discovery_edge_keys`); err != nil {
			return nil, fmt.Errorf("reset discovery edge lookup table failed: %w", err)
		}
		if _, err := tx.Exec(`CREATE TEMP TABLE _kestrel_discovery_edge_keys (
			from_node_id TEXT NOT NULL,
			to_node_id TEXT NOT NULL,
			kind TEXT NOT NULL
		)`); err != nil {
			return nil, fmt.Errorf("create discovery edge lookup table failed: %w", err)
		}
		const edgeTripleChunk = 200
		for start := 0; start < len(triples); start += edgeTripleChunk {
			end := start + edgeTripleChunk
			if end > len(triples) {
				end = len(triples)
			}
			chunk := triples[start:end]
			var values strings.Builder
			values.WriteString(`INSERT INTO temp._kestrel_discovery_edge_keys (from_node_id, to_node_id, kind) VALUES `)
			args := make([]interface{}, 0, len(chunk)*3)
			for i, triple := range chunk {
				if i > 0 {
					values.WriteString(",")
				}
				values.WriteString("(?, ?, ?)")
				args = append(args, triple.fromID, triple.toID, triple.kind)
			}
			if _, err := tx.Exec(values.String(), args...); err != nil {
				return nil, fmt.Errorf("populate discovery edge lookup table failed: %w", err)
			}
		}
		edgeRows, err := tx.Query(
			`SELECT e.from_node_id, e.to_node_id, e.kind, e.id, e.created_at
			 FROM temp._kestrel_discovery_edge_keys k
			 JOIN discovery_edges e
			   ON e.project_id = ? AND e.from_node_id = k.from_node_id
			  AND e.to_node_id = k.to_node_id AND e.kind = k.kind`,
			projectID,
		)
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
		if _, err := tx.Exec(`DROP TABLE IF EXISTS temp._kestrel_discovery_edge_keys`); err != nil {
			return nil, fmt.Errorf("drop discovery edge lookup table failed: %w", err)
		}
	}

	insertEdgeStmt, err := tx.Prepare(`INSERT INTO discovery_edges
		(id, project_id, from_node_id, to_node_id, kind, label, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return nil, fmt.Errorf("prepare discovery edge insert failed: %w", err)
	}
	defer insertEdgeStmt.Close()
	updateEdgeStmt, err := tx.Prepare(`UPDATE discovery_edges SET label = CASE WHEN ? != '' THEN ? ELSE label END, updated_at = ?
		WHERE id = ? AND project_id = ?`)
	if err != nil {
		return nil, fmt.Errorf("prepare discovery edge update failed: %w", err)
	}
	defer updateEdgeStmt.Close()

	for _, incoming := range incomingEdges {
		edge := incoming.edge
		existing, exists := existingEdges[incoming.key]
		if exists {
			edge.ID = existing.id
			if _, err := updateEdgeStmt.Exec(
				edge.Label, edge.Label, now, existing.id, projectID,
			); err != nil {
				return nil, fmt.Errorf("update discovery edge failed: %w", err)
			}
		} else {
			edgeID := uuid.New().String()
			edge.ID = edgeID
			if _, err := insertEdgeStmt.Exec(
				edgeID, projectID, incoming.fromID, incoming.toID, edge.Kind, edge.Label, now, now,
			); err != nil {
				return nil, fmt.Errorf("insert discovery edge failed: %w", err)
			}
			existingEdges[incoming.key] = existingEdge{id: edgeID, createdAt: now}
			existing = existingEdges[incoming.key]
		}
		edge.ProjectID = projectID
		edge.FromNodeID = incoming.fromID
		edge.ToNodeID = incoming.toID
		edge.CreatedAt = now
		edge.UpdatedAt = now
		if !existing.createdAt.IsZero() {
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
