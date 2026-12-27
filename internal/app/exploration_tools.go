package app

import (
	"context"
	"fmt"
	"strings"
	"time"

	"kestrel/internal/config"
	"kestrel/internal/database"
	"kestrel/internal/demoguard"
	"kestrel/internal/exploration"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"

	"go.uber.org/zap"
)

// registerExplorationTools registers the opt-in persistent per-task exploration
// graph and intent queue. Off by default: unless exploration.enabled is true no
// tool is registered and no graph row is written. Every tool requires the
// current conversation to be bound to a project; anchors must point at real
// resources owned by that project. Graph contents are agent-stated coordination
// metadata, never proof of testing or finding validity.
func registerExplorationTools(mcpServer *mcp.Server, db *database.DB, cfg *config.Config, logger *zap.Logger) {
	if mcpServer == nil || db == nil || cfg == nil || !cfg.Exploration.Enabled {
		if logger != nil {
			logger.Debug("exploration tools not registered (not enabled)")
		}
		return
	}
	// Hosted demo mode is bounded to read-only operator-visible surfaces;
	// persistent project-bound graph writes are not exposed there.
	if demoguard.Global().Enabled() {
		if logger != nil {
			logger.Debug("exploration tools not registered in hosted demo mode")
		}
		return
	}
	limits := exploration.Limits{
		MaxNodes:       cfg.Exploration.EffectiveMaxNodes(),
		MaxEdges:       cfg.Exploration.EffectiveMaxEdges(),
		MaxOpenIntents: cfg.Exploration.EffectiveMaxOpenIntents(),
	}
	claimLease := cfg.Exploration.ClaimLeaseDuration()

	recordTool := mcp.Tool{
		Name: builtin.ToolRecordExplorationNode,
		Description: "Record one node in the current task's persistent exploration graph: a goal, fact, finding or hint with optional lineage from a parent node and anchors to shared project resources (asset, finding, surface, fact). " +
			"Use this to keep what the task is trying to achieve, what it observed and how records relate across steps. " +
			"Nodes are agent-stated coordination metadata, not proof that a target was tested or that a finding is valid. Requires the current conversation to be bound to a project.",
		ShortDescription: "Record a goal/fact/finding/hint node in the task exploration graph",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"kind":      map[string]interface{}{"type": "string", "description": "Node kind: goal | fact | finding | hint. Use add_exploration_intent for intent nodes."},
				"title":     map[string]interface{}{"type": "string", "description": "Short node title (at most 200 characters)."},
				"body":      map[string]interface{}{"type": "string", "description": "Optional bounded details (at most 4000 characters)."},
				"parent_id": map[string]interface{}{"type": "string", "description": "Optional existing node in this task graph to link from."},
				"edge_kind": map[string]interface{}{"type": "string", "description": "Optional lineage edge from parent_id: spawns | derived_from | yields | proves (default derived_from)."},
				"anchors": map[string]interface{}{
					"type":        "array",
					"description": "Optional anchors to project resources; at most 20, each must exist in the project.",
					"items": map[string]interface{}{
						"type": "object",
						"properties": map[string]interface{}{
							"resource_type": map[string]interface{}{"type": "string", "description": "asset | finding | surface | fact"},
							"resource_id":   map[string]interface{}{"type": "string", "description": "ID of the project resource"},
						},
						"required": []string{"resource_type", "resource_id"},
					},
				},
			},
			"required": []string{"kind", "title"},
		},
	}
	mcpServer.RegisterTool(recordTool, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		projectID, convID, err := testCoverageProject(db, ctx)
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		kind := strings.ToLower(strings.TrimSpace(strArg(args, "kind")))
		if kind == exploration.KindIntent {
			return textResult("error: use add_exploration_intent to create intent nodes", true), nil
		}
		anchors, err := explorationAnchorsArg(args["anchors"])
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		node := &exploration.Node{
			Kind:    kind,
			Title:   strArg(args, "title"),
			Body:    strArg(args, "body"),
			Anchors: anchors,
		}
		saved, err := db.SaveExplorationNode(projectID, convID, node, strArg(args, "parent_id"), strArg(args, "edge_kind"), limits)
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		if logger != nil {
			logger.Info("exploration node recorded",
				zap.String("project_id", projectID),
				zap.String("conversation_id", convID),
				zap.String("node_id", saved.ID),
				zap.String("kind", saved.Kind),
			)
		}
		return jsonResult(map[string]interface{}{
			"project_id":      projectID,
			"conversation_id": convID,
			"node":            saved,
			"note":            "Agent-stated exploration metadata only; it is not proof that a target was tested or that a finding is valid.",
		}, false), nil
	})

	linkTool := mcp.Tool{
		Name:             builtin.ToolLinkExplorationNodes,
		Description:      "Add a directed lineage edge (spawns | derived_from | yields | proves) between two existing nodes in the current task's exploration graph. Re-linking the same pair and kind is idempotent. Both nodes must already belong to the current task graph.",
		ShortDescription: "Link two exploration graph nodes with a lineage edge",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"from_node_id": map[string]interface{}{"type": "string", "description": "Source node ID in the current task graph."},
				"to_node_id":   map[string]interface{}{"type": "string", "description": "Target node ID in the current task graph."},
				"kind":         map[string]interface{}{"type": "string", "description": "Edge kind: spawns | derived_from | yields | proves."},
				"label":        map[string]interface{}{"type": "string", "description": "Optional short label (at most 200 characters)."},
			},
			"required": []string{"from_node_id", "to_node_id", "kind"},
		},
	}
	mcpServer.RegisterTool(linkTool, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		projectID, convID, err := testCoverageProject(db, ctx)
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		edge, err := db.LinkExplorationNodes(projectID, convID,
			strArg(args, "from_node_id"), strArg(args, "to_node_id"), strArg(args, "kind"), strArg(args, "label"), limits)
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		return jsonResult(map[string]interface{}{
			"project_id":      projectID,
			"conversation_id": convID,
			"edge":            edge,
		}, false), nil
	})

	intentTool := mcp.Tool{
		Name:             builtin.ToolAddExplorationIntent,
		Description:      "Add a pending intent to the current task's persistent intent queue in the exploration graph. Optionally link it from an existing parent node with an edge kind (default spawns), and declare prerequisites that must be satisfied before the intent is ready: blocked_by intent IDs (all must be completed and valid), any_of intent IDs (at least one completed and valid), and required_fact_keys (existing project fact keys that must remain active). Referenced intents must already exist in the same task graph, which keeps the plan acyclic by construction. Workers claim the oldest ready pending intent with claim_exploration_intent and finish it with update_exploration_intent. Prerequisites are coordination metadata, not authorization to exceed scope or capability guards.",
		ShortDescription: "Queue a pending exploration intent in the task graph",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"title":     map[string]interface{}{"type": "string", "description": "Short intent title (at most 200 characters)."},
				"body":      map[string]interface{}{"type": "string", "description": "Optional bounded details (at most 4000 characters)."},
				"parent_id": map[string]interface{}{"type": "string", "description": "Optional existing node in this task graph to link from."},
				"edge_kind": map[string]interface{}{"type": "string", "description": "Optional lineage edge from parent_id: spawns | derived_from | yields | proves (default spawns)."},
				"blocked_by": map[string]interface{}{
					"type":        "array",
					"description": "Optional intent IDs in this task graph that must all be completed and not invalidated before this intent is ready (at most 20 prerequisites combined across lists).",
					"items":       map[string]interface{}{"type": "string"},
				},
				"any_of": map[string]interface{}{
					"type":        "array",
					"description": "Optional intent IDs in this task graph where at least one must be completed and not invalidated before this intent is ready.",
					"items":       map[string]interface{}{"type": "string"},
				},
				"required_fact_keys": map[string]interface{}{
					"type":        "array",
					"description": "Optional existing project fact keys that must remain active (not deprecated). Deprecating or deleting one blocks pending dependent intents and reports claimed/completed dependents as invalidated until restored.",
					"items":       map[string]interface{}{"type": "string"},
				},
				"anchors": map[string]interface{}{
					"type":        "array",
					"description": "Optional anchors to project resources; at most 20, each must exist in the project.",
					"items": map[string]interface{}{
						"type": "object",
						"properties": map[string]interface{}{
							"resource_type": map[string]interface{}{"type": "string", "description": "asset | finding | surface | fact"},
							"resource_id":   map[string]interface{}{"type": "string", "description": "ID of the project resource"},
						},
						"required": []string{"resource_type", "resource_id"},
					},
				},
			},
			"required": []string{"title"},
		},
	}
	mcpServer.RegisterTool(intentTool, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		projectID, convID, err := testCoverageProject(db, ctx)
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		anchors, err := explorationAnchorsArg(args["anchors"])
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		blockedBy, err := explorationStringListArg(args["blocked_by"], "blocked_by")
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		anyOf, err := explorationStringListArg(args["any_of"], "any_of")
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		requiredFacts, err := explorationStringListArg(args["required_fact_keys"], "required_fact_keys")
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		parentID := strArg(args, "parent_id")
		edgeKind := strings.TrimSpace(strArg(args, "edge_kind"))
		if parentID != "" && edgeKind == "" {
			edgeKind = exploration.EdgeSpawns
		}
		node := &exploration.Node{
			Kind:             exploration.KindIntent,
			Title:            strArg(args, "title"),
			Body:             strArg(args, "body"),
			Anchors:          anchors,
			BlockedBy:        blockedBy,
			AnyOf:            anyOf,
			RequiredFactKeys: requiredFacts,
		}
		saved, err := db.SaveExplorationNode(projectID, convID, node, parentID, edgeKind, limits)
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		return jsonResult(map[string]interface{}{
			"project_id":      projectID,
			"conversation_id": convID,
			"intent":          saved,
			"note":            "Queued intent and its prerequisites are coordination metadata only; readiness is derived, and neither widens scope or capability guards.",
		}, false), nil
	})

	claimTool := mcp.Tool{
		Name:             builtin.ToolClaimExplorationIntent,
		Description:      "Atomically claim the oldest ready pending intent in the current task's exploration graph for a named worker. A pending intent is ready only when its blocked_by, any_of and required_fact_keys prerequisites are satisfied; blocked intents stay pending and are skipped. Returns claimed=false with pending/ready/blocked counts and blocked reasons when no ready intent exists. The claim is recorded with status=claimed and claimed_by; finish or release it with update_exploration_intent. When exploration.claim_lease_seconds is configured, claims older than that lease are first returned to pending for another worker, then readiness is re-evaluated.",
		ShortDescription: "Claim the oldest ready pending exploration intent for a worker",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"claimed_by": map[string]interface{}{"type": "string", "description": "Worker label claiming the intent (default worker)."},
			},
		},
	}
	mcpServer.RegisterTool(claimTool, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		projectID, convID, err := testCoverageProject(db, ctx)
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		worker := strings.TrimSpace(strArg(args, "claimed_by"))
		if worker == "" {
			worker = "worker"
		}
		outcome, err := db.ClaimExplorationIntentOutcome(projectID, convID, worker, claimLease)
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		leaseSeconds := int(claimLease / time.Second)
		if outcome.Intent == nil {
			note := "No pending intent is queued in this task graph."
			if outcome.Blocked > 0 {
				note = "No ready intent: pending intents are blocked by unsatisfied prerequisites."
			}
			response := map[string]interface{}{
				"project_id":      projectID,
				"conversation_id": convID,
				"claimed":         false,
				"intent":          nil,
				"lease_seconds":   leaseSeconds,
				"pending":         outcome.Pending,
				"ready":           outcome.Ready,
				"blocked":         outcome.Blocked,
				"note":            note,
			}
			if len(outcome.BlockedReasons) > 0 {
				response["blocked_reasons"] = outcome.BlockedReasons
			}
			return jsonResult(response, false), nil
		}
		return jsonResult(map[string]interface{}{
			"project_id":      projectID,
			"conversation_id": convID,
			"claimed":         true,
			"intent":          outcome.Intent,
			"lease_seconds":   leaseSeconds,
		}, false), nil
	})

	updateTool := mcp.Tool{
		Name:             builtin.ToolUpdateExplorationIntent,
		Description:      "Finish a claimed exploration intent with status completed (result required), failed or cancelled, or release it back to pending with status pending (result must be empty). The claimed_by worker must match the recorded claim. A recorded outcome is not rewritten if a prerequisite fact is later revoked: graph evaluation reports the intent as invalidated until the fact is restored.", //nolint:misspell // status wire value shared with the API and persistence.
		ShortDescription: "Complete, fail, cancel or release a claimed exploration intent",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"intent_id":  map[string]interface{}{"type": "string", "description": "Intent node ID in the current task graph."},
				"claimed_by": map[string]interface{}{"type": "string", "description": "Worker label recorded when the intent was claimed."},
				"status":     map[string]interface{}{"type": "string", "description": "Resulting status: completed | failed | cancelled | pending."},
				"result":     map[string]interface{}{"type": "string", "description": "Bounded outcome summary; required for completed and empty when releasing to pending."},
			},
			"required": []string{"intent_id", "claimed_by", "status"},
		},
	}
	mcpServer.RegisterTool(updateTool, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		projectID, convID, err := testCoverageProject(db, ctx)
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		node, err := db.UpdateExplorationIntent(projectID, convID,
			strArg(args, "intent_id"), strArg(args, "claimed_by"), strArg(args, "status"), strArg(args, "result"))
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		return jsonResult(map[string]interface{}{
			"project_id":      projectID,
			"conversation_id": convID,
			"intent":          node,
		}, false), nil
	})

	graphTool := mcp.Tool{
		Name:             builtin.ToolGetExplorationGraph,
		Description:      "Return a bounded view of the current task's persisted exploration graph: nodes (goal, intent, fact, finding, hint), lineage edges (spawns, derived_from, yields, proves), anchors to shared project resources, open intent count, derived ready/blocked/invalidated intent IDs with stable reason codes, and truncation state. Readiness is derived on every read from the full task graph and current project-fact states before filters or limits are applied. Optional kind and status filters narrow the node list. Graph entries and derived states are agent-stated coordination metadata, not proof of testing or finding validity.",
		ShortDescription: "Get the current task's exploration graph and intent queue",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"kind":      map[string]interface{}{"type": "string", "description": "Optional node kind filter: goal | intent | fact | finding | hint."},
				"status":    map[string]interface{}{"type": "string", "description": "Optional intent status filter: pending | claimed | completed | failed | cancelled."},
				"max_nodes": map[string]interface{}{"type": "integer", "description": "Maximum nodes to return (default 200, max 1000)."},
				"max_edges": map[string]interface{}{"type": "integer", "description": "Maximum edges to return (default 500, max 2000)."},
			},
		},
	}
	mcpServer.RegisterTool(graphTool, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		projectID, convID, err := testCoverageProject(db, ctx)
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		maxNodes := 200
		if v, ok := args["max_nodes"]; ok && v != nil {
			requested, convErr := optionalPositiveIntArg(v, "max_nodes")
			if convErr != nil {
				return textResult("error: "+convErr.Error(), true), nil
			}
			if requested > 0 {
				maxNodes = requested
			}
		}
		if maxNodes > exploration.MaxGraphNodes {
			maxNodes = exploration.MaxGraphNodes
		}
		maxEdges := 500
		if v, ok := args["max_edges"]; ok && v != nil {
			requested, convErr := optionalPositiveIntArg(v, "max_edges")
			if convErr != nil {
				return textResult("error: "+convErr.Error(), true), nil
			}
			if requested > 0 {
				maxEdges = requested
			}
		}
		if maxEdges > exploration.MaxGraphEdges {
			maxEdges = exploration.MaxGraphEdges
		}
		graph, err := db.GetExplorationGraph(projectID, convID, exploration.NodeFilter{
			Kind:   strArg(args, "kind"),
			Status: strArg(args, "status"),
		}, maxNodes, maxEdges)
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		response := map[string]interface{}{
			"project_id":          graph.ProjectID,
			"conversation_id":     graph.ConversationID,
			"node_count":          graph.NodeCount,
			"edge_count":          graph.EdgeCount,
			"open_intents":        graph.OpenIntents,
			"truncated":           graph.Truncated,
			"ready_intents":       graph.ReadyIntents,
			"blocked_intents":     graph.BlockedIntents,
			"invalidated_intents": graph.InvalidatedIntents,
			"nodes":               graph.Nodes,
			"edges":               graph.Edges,
			"note":                "Agent-stated exploration metadata only: nodes, edges, anchors and derived ready/blocked/invalidated states are not proof that a target was tested or that a finding is valid. Readiness and invalidation are derived from the full task graph and current project-fact states; queued intents and prerequisites do not widen scope or capability guards.",
		}
		if len(graph.IntentReasons) > 0 {
			response["intent_reasons"] = graph.IntentReasons
		}
		return jsonResult(response, false), nil
	})
}

func explorationStringListArg(raw interface{}, field string) ([]string, error) {
	if raw == nil {
		return nil, nil
	}
	var items []interface{}
	switch typed := raw.(type) {
	case []interface{}:
		items = typed
	case []string:
		items = make([]interface{}, 0, len(typed))
		for _, item := range typed {
			items = append(items, item)
		}
	default:
		return nil, fmt.Errorf("%s must be an array of strings", field)
	}
	if len(items) > exploration.MaxPrerequisitesPerIntent {
		return nil, fmt.Errorf("%s: at most %d entries are allowed per intent", field, exploration.MaxPrerequisitesPerIntent)
	}
	out := make([]string, 0, len(items))
	for i, item := range items {
		value, ok := item.(string)
		if !ok {
			return nil, fmt.Errorf("%s[%d] must be a string", field, i)
		}
		value = strings.TrimSpace(value)
		if value == "" {
			return nil, fmt.Errorf("%s[%d] must not be empty", field, i)
		}
		out = append(out, value)
	}
	return out, nil
}

func explorationAnchorsArg(raw interface{}) ([]exploration.Anchor, error) {
	if raw == nil {
		return nil, nil
	}
	items, ok := raw.([]interface{})
	if !ok {
		if typed, ok := raw.([]map[string]interface{}); ok {
			items = make([]interface{}, 0, len(typed))
			for _, item := range typed {
				items = append(items, item)
			}
		} else {
			return nil, fmt.Errorf("anchors must be an array of objects")
		}
	}
	if len(items) > exploration.MaxAnchorsPerNode {
		return nil, fmt.Errorf("at most %d anchors are allowed per node", exploration.MaxAnchorsPerNode)
	}
	out := make([]exploration.Anchor, 0, len(items))
	for i, item := range items {
		obj, ok := item.(map[string]interface{})
		if !ok {
			return nil, fmt.Errorf("anchors[%d] must be an object", i)
		}
		anchor := exploration.Anchor{
			ResourceType: fmt.Sprintf("%v", obj["resource_type"]),
			ResourceID:   fmt.Sprintf("%v", obj["resource_id"]),
		}
		if obj["resource_type"] == nil || obj["resource_id"] == nil {
			return nil, fmt.Errorf("anchors[%d] requires resource_type and resource_id", i)
		}
		normalized, err := exploration.NormalizeAnchor(anchor)
		if err != nil {
			return nil, fmt.Errorf("anchors[%d]: %w", i, err)
		}
		out = append(out, normalized)
	}
	return out, nil
}
