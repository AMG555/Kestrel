package app

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kestrel/internal/authctx"
	"kestrel/internal/config"
	"kestrel/internal/database"
	"kestrel/internal/demoguard"
	"kestrel/internal/exploration"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"

	"go.uber.org/zap"
)

func newExplorationToolEnv(t *testing.T, enabled bool, configure func(*config.Config)) (*mcp.Server, context.Context, *database.DB, *database.Project, *database.Conversation) {
	t.Helper()
	db, err := database.NewDB(filepath.Join(t.TempDir(), "exploration-tool.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	proj, err := db.CreateProject(&database.Project{Name: "Exploration"})
	if err != nil {
		t.Fatal(err)
	}
	conv, err := db.CreateConversation("exploration", database.ConversationCreateMeta{ProjectID: proj.ID})
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.Exploration.Enabled = enabled
	if configure != nil {
		configure(cfg)
	}
	server := mcp.NewServer(zap.NewNop())
	registerExplorationTools(server, db, cfg, zap.NewNop())
	ctx := mcp.WithMCPConversationID(context.Background(), conv.ID)
	return server, ctx, db, proj, conv
}

func callExplorationTool(t *testing.T, server *mcp.Server, ctx context.Context, name string, args map[string]interface{}) map[string]interface{} {
	t.Helper()
	result, _, err := server.CallTool(ctx, name, args)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if result == nil || result.IsError {
		t.Fatalf("%s rejected: %#v", name, result)
	}
	text := toolResultText(result)
	var out map[string]interface{}
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("%s output is not JSON: %v\n%s", name, err, text)
	}
	return out
}

func explorationToolError(t *testing.T, server *mcp.Server, ctx context.Context, name string, args map[string]interface{}, want string) {
	t.Helper()
	result, _, err := server.CallTool(ctx, name, args)
	if err != nil {
		t.Fatalf("%s returned transport error: %v", name, err)
	}
	if result == nil || !result.IsError {
		t.Fatalf("%s unexpectedly succeeded: %#v", name, result)
	}
	if want != "" && !strings.Contains(toolResultText(result), want) {
		t.Fatalf("%s error %q does not contain %q", name, toolResultText(result), want)
	}
}

func TestExplorationToolsDisabledByDefault(t *testing.T) {
	server, _, _, _, _ := newExplorationToolEnv(t, false, nil)
	for _, name := range []string{
		builtin.ToolRecordExplorationNode, builtin.ToolLinkExplorationNodes,
		builtin.ToolAddExplorationIntent, builtin.ToolClaimExplorationIntent,
		builtin.ToolUpdateExplorationIntent, builtin.ToolGetExplorationGraph,
	} {
		if server.ToolExists(name) {
			t.Fatalf("disabled exploration registered %s", name)
		}
	}
	enabled, _, _, _, _ := newExplorationToolEnv(t, true, nil)
	for _, name := range []string{
		builtin.ToolRecordExplorationNode, builtin.ToolLinkExplorationNodes,
		builtin.ToolAddExplorationIntent, builtin.ToolClaimExplorationIntent,
		builtin.ToolUpdateExplorationIntent, builtin.ToolGetExplorationGraph,
	} {
		if !enabled.ToolExists(name) {
			t.Fatalf("enabled exploration did not register %s", name)
		}
	}
}

func TestExplorationToolsEndToEnd(t *testing.T) {
	server, ctx, db, proj, conv := newExplorationToolEnv(t, true, nil)
	fact, err := db.UpsertProjectFact(&database.ProjectFact{
		ProjectID: proj.ID, FactKey: "target-auth", Category: "target",
		Summary: "Login requires MFA", Confidence: "confirmed",
	})
	if err != nil {
		t.Fatal(err)
	}
	vuln, err := db.CreateVulnerability(&database.Vulnerability{
		ConversationID: conv.ID, ProjectID: proj.ID, Title: "Reflected XSS", Severity: "medium",
	})
	if err != nil {
		t.Fatal(err)
	}

	goalOut := callExplorationTool(t, server, ctx, builtin.ToolRecordExplorationNode, map[string]interface{}{
		"kind": "goal", "title": "Map authenticated attack surface",
	})
	goal := goalOut["node"].(map[string]interface{})
	goalID := goal["id"].(string)
	if goalID == "" || goal["kind"] != "goal" {
		t.Fatalf("goal node = %#v", goal)
	}

	intentOut := callExplorationTool(t, server, ctx, builtin.ToolAddExplorationIntent, map[string]interface{}{
		"title": "Probe search endpoint", "body": "try reflected parameters",
		"parent_id": goalID, "anchors": []interface{}{
			map[string]interface{}{"resource_type": "fact", "resource_id": fact.ID},
		},
	})
	intentNode := intentOut["intent"].(map[string]interface{})
	intentID := intentNode["id"].(string)
	if intentNode["status"] != exploration.StatusPending || intentNode["kind"] != exploration.KindIntent {
		t.Fatalf("intent node = %#v", intentNode)
	}
	if anchors, _ := intentNode["anchors"].([]interface{}); len(anchors) != 1 {
		t.Fatalf("intent anchors = %#v", intentNode["anchors"])
	}
	callExplorationTool(t, server, ctx, builtin.ToolAddExplorationIntent, map[string]interface{}{
		"title": "Check session cookie flags",
	})

	graphOut := callExplorationTool(t, server, ctx, builtin.ToolGetExplorationGraph, map[string]interface{}{})
	if graphOut["node_count"].(float64) != 3 || graphOut["open_intents"].(float64) != 2 || graphOut["edge_count"].(float64) != 1 {
		t.Fatalf("initial graph = %#v", graphOut)
	}
	if note, _ := graphOut["note"].(string); !strings.Contains(note, "not proof") {
		t.Fatalf("graph note is missing bounded wording: %q", note)
	}
	edges := graphOut["edges"].([]interface{})
	edge := edges[0].(map[string]interface{})
	if edge["kind"] != exploration.EdgeSpawns || edge["from_node_id"] != goalID || edge["to_node_id"] != intentID {
		t.Fatalf("spawn edge = %#v", edge)
	}

	// Wrong worker cannot finish a claimed intent; the claim is exclusive.
	claimOut := callExplorationTool(t, server, ctx, builtin.ToolClaimExplorationIntent, map[string]interface{}{"claimed_by": "worker-a"})
	if claimOut["claimed"] != true {
		t.Fatalf("claim = %#v", claimOut)
	}
	claimed := claimOut["intent"].(map[string]interface{})
	if claimed["id"] != intentID || claimed["status"] != exploration.StatusClaimed || claimed["claimed_by"] != "worker-a" {
		t.Fatalf("claimed intent = %#v", claimed)
	}
	explorationToolError(t, server, ctx, builtin.ToolUpdateExplorationIntent, map[string]interface{}{
		"intent_id": intentID, "claimed_by": "worker-b", "status": "completed", "result": "probed",
	}, "different worker")
	explorationToolError(t, server, ctx, builtin.ToolUpdateExplorationIntent, map[string]interface{}{
		"intent_id": intentID, "claimed_by": "worker-a", "status": "completed", "result": "",
	}, "result is required")

	// Release back to pending, then a different worker can claim it.
	released := callExplorationTool(t, server, ctx, builtin.ToolUpdateExplorationIntent, map[string]interface{}{
		"intent_id": intentID, "claimed_by": "worker-a", "status": "pending",
	})
	if claimedBy, _ := released["intent"].(map[string]interface{})["claimed_by"].(string); claimedBy != "" {
		t.Fatalf("released intent = %#v", released)
	}
	reclaim := callExplorationTool(t, server, ctx, builtin.ToolClaimExplorationIntent, map[string]interface{}{"claimed_by": "worker-b"})
	if reclaim["intent"].(map[string]interface{})["id"] != intentID {
		t.Fatalf("reclaim = %#v", reclaim)
	}
	done := callExplorationTool(t, server, ctx, builtin.ToolUpdateExplorationIntent, map[string]interface{}{
		"intent_id": intentID, "claimed_by": "worker-b", "status": "completed", "result": "reflected param confirmed in response",
	})
	if done["intent"].(map[string]interface{})["status"] != exploration.StatusCompleted {
		t.Fatalf("completed intent = %#v", done)
	}

	findingOut := callExplorationTool(t, server, ctx, builtin.ToolRecordExplorationNode, map[string]interface{}{
		"kind": "finding", "title": "Reflected XSS lead", "parent_id": intentID, "edge_kind": "yields",
		"anchors": []interface{}{
			map[string]interface{}{"resource_type": "finding", "resource_id": vuln.ID},
			map[string]interface{}{"resource_type": "fact", "resource_id": fact.ID},
		},
	})
	findingID := findingOut["node"].(map[string]interface{})["id"].(string)
	linkOut := callExplorationTool(t, server, ctx, builtin.ToolLinkExplorationNodes, map[string]interface{}{
		"from_node_id": findingID, "to_node_id": goalID, "kind": "proves", "label": "supports goal",
	})
	linkID := linkOut["edge"].(map[string]interface{})["id"].(string)
	dupOut := callExplorationTool(t, server, ctx, builtin.ToolLinkExplorationNodes, map[string]interface{}{
		"from_node_id": findingID, "to_node_id": goalID, "kind": "proves",
	})
	if dupOut["edge"].(map[string]interface{})["id"] != linkID {
		t.Fatalf("idempotent link returned a new id: %#v", dupOut)
	}

	// Remaining pending intent can be claimed and cancelled; empty queue then reports none.
	next := callExplorationTool(t, server, ctx, builtin.ToolClaimExplorationIntent, map[string]interface{}{"claimed_by": "worker-c"})
	if next["claimed"] != true {
		t.Fatalf("second claim = %#v", next)
	}
	explorationToolError(t, server, ctx, builtin.ToolUpdateExplorationIntent, map[string]interface{}{
		"intent_id": findingID, "claimed_by": "worker-c", "status": "cancelled",
	}, "not an intent")
	empty := callExplorationTool(t, server, ctx, builtin.ToolClaimExplorationIntent, map[string]interface{}{"claimed_by": "worker-c"})
	if empty["claimed"] != false || empty["intent"] != nil {
		t.Fatalf("empty claim = %#v", empty)
	}

	finalGraph := callExplorationTool(t, server, ctx, builtin.ToolGetExplorationGraph, map[string]interface{}{"kind": "finding"})
	nodes := finalGraph["nodes"].([]interface{})
	if len(nodes) != 1 || nodes[0].(map[string]interface{})["id"] != findingID {
		t.Fatalf("filtered graph = %#v", finalGraph)
	}
	if finalGraph["open_intents"].(float64) != 1 {
		t.Fatalf("open intents before finishing second claim = %v", finalGraph["open_intents"])
	}
}

func TestExplorationToolsRejectInvalidNodesEdgesAndAnchors(t *testing.T) {
	server, ctx, db, proj, _ := newExplorationToolEnv(t, true, nil)

	explorationToolError(t, server, ctx, builtin.ToolRecordExplorationNode, map[string]interface{}{
		"kind": "intent", "title": "use add tool",
	}, "add_exploration_intent")
	explorationToolError(t, server, ctx, builtin.ToolRecordExplorationNode, map[string]interface{}{
		"kind": "bogus", "title": "x",
	}, "kind must be one of")
	explorationToolError(t, server, ctx, builtin.ToolRecordExplorationNode, map[string]interface{}{
		"kind": "fact", "title": "x",
		"anchors": []interface{}{map[string]interface{}{"resource_type": "asset", "resource_id": "missing"}},
	}, "anchor asset:missing not found")
	explorationToolError(t, server, ctx, builtin.ToolAddExplorationIntent, map[string]interface{}{
		"title": "bad edge", "edge_kind": "proves",
	}, "edge_kind requires parent_id")

	goal := callExplorationTool(t, server, ctx, builtin.ToolRecordExplorationNode, map[string]interface{}{
		"kind": "goal", "title": "goal",
	})["node"].(map[string]interface{})["id"].(string)
	explorationToolError(t, server, ctx, builtin.ToolLinkExplorationNodes, map[string]interface{}{
		"from_node_id": goal, "to_node_id": goal, "kind": "derived_from",
	}, "cannot connect a node to itself")
	explorationToolError(t, server, ctx, builtin.ToolRecordExplorationNode, map[string]interface{}{
		"kind": "fact", "title": "x", "parent_id": goal, "edge_kind": "bogus",
	}, "edge kind must be one of")

	// Another project's resource cannot be anchored, even if the ID exists.
	otherProject, err := db.CreateProject(&database.Project{Name: "Other"})
	if err != nil {
		t.Fatal(err)
	}
	otherFact, err := db.UpsertProjectFact(&database.ProjectFact{
		ProjectID: otherProject.ID, FactKey: "other-secret", Summary: "not mine", Confidence: "confirmed",
	})
	if err != nil {
		t.Fatal(err)
	}
	explorationToolError(t, server, ctx, builtin.ToolRecordExplorationNode, map[string]interface{}{
		"kind": "fact", "title": "cross project",
		"anchors": []interface{}{map[string]interface{}{"resource_type": "fact", "resource_id": otherFact.ID}},
	}, "not found in project")

	// A graph in one task cannot link to a node from a sibling conversation.
	otherConv, err := db.CreateConversation("other task", database.ConversationCreateMeta{ProjectID: proj.ID})
	if err != nil {
		t.Fatal(err)
	}
	otherCtx := mcp.WithMCPConversationID(context.Background(), otherConv.ID)
	sibling := callExplorationTool(t, server, otherCtx, builtin.ToolRecordExplorationNode, map[string]interface{}{
		"kind": "fact", "title": "sibling fact",
	})["node"].(map[string]interface{})["id"].(string)
	explorationToolError(t, server, ctx, builtin.ToolLinkExplorationNodes, map[string]interface{}{
		"from_node_id": goal, "to_node_id": sibling, "kind": "derived_from",
	}, "current task graph")

	// A conversation without a project cannot use the graph tools.
	unbound, err := db.CreateConversation("unbound", database.ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	explorationToolError(t, server, mcp.WithMCPConversationID(context.Background(), unbound.ID),
		builtin.ToolGetExplorationGraph, map[string]interface{}{}, "not bound to a project")
}

func TestExplorationToolsAuthorization(t *testing.T) {
	_, _, db, _, conv := newExplorationToolEnv(t, true, nil)
	user, err := db.CreateRBACUser("explore-user", "Explore User", "hash", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	authorize := mcpToolAuthorizer(db)
	ctxBase := mcp.WithMCPConversationID(context.Background(), conv.ID)
	readCtx := authctx.WithPrincipal(ctxBase, authctx.NewPrincipal(user.ID, user.Username, database.RBACScopeAll, map[string]bool{"project:read": true}))
	writeCtx := authctx.WithPrincipal(ctxBase, authctx.NewPrincipal(user.ID, user.Username, database.RBACScopeAll, map[string]bool{"project:write": true}))

	if err := authorize(readCtx, builtin.ToolGetExplorationGraph, nil); err != nil {
		t.Fatalf("project:read should authorize get_exploration_graph: %v", err)
	}
	for _, tool := range []string{
		builtin.ToolRecordExplorationNode, builtin.ToolLinkExplorationNodes,
		builtin.ToolAddExplorationIntent, builtin.ToolClaimExplorationIntent,
		builtin.ToolUpdateExplorationIntent,
	} {
		if err := authorize(readCtx, tool, nil); err == nil {
			t.Fatalf("%s was allowed without project:write", tool)
		}
		if err := authorize(writeCtx, tool, nil); err != nil {
			t.Fatalf("project:write should authorize %s: %v", tool, err)
		}
	}
	if err := authorize(writeCtx, builtin.ToolGetExplorationGraph, nil); err == nil {
		t.Fatal("get_exploration_graph was allowed without project:read")
	}
}

func TestExplorationToolsRefuseHostedDemoMode(t *testing.T) {
	demoguard.SetGlobal(demoguard.New(demoguard.Config{Enabled: true}))
	defer demoguard.SetGlobal(nil)
	server, _, _, _, _ := newExplorationToolEnv(t, true, nil)
	if server.ToolExists(builtin.ToolRecordExplorationNode) || server.ToolExists(builtin.ToolGetExplorationGraph) {
		t.Fatal("exploration tools registered in hosted demo mode")
	}
}

func TestExplorationToolsClaimLeaseReclaimsExpiredClaim(t *testing.T) {
	server, ctx, db, _, _ := newExplorationToolEnv(t, true, func(cfg *config.Config) {
		cfg.Exploration.ClaimLeaseSeconds = 60
	})
	intentID := callExplorationTool(t, server, ctx, builtin.ToolAddExplorationIntent, map[string]interface{}{
		"title": "Long running probe",
	})["intent"].(map[string]interface{})["id"].(string)

	first := callExplorationTool(t, server, ctx, builtin.ToolClaimExplorationIntent, map[string]interface{}{"claimed_by": "worker-a"})
	if first["claimed"] != true || first["lease_seconds"].(float64) != 60 {
		t.Fatalf("first claim = %#v", first)
	}
	if _, err := db.Exec(`UPDATE exploration_nodes SET updated_at = ? WHERE id = ?`,
		time.Now().UTC().Add(-2*time.Minute), intentID); err != nil {
		t.Fatal(err)
	}
	second := callExplorationTool(t, server, ctx, builtin.ToolClaimExplorationIntent, map[string]interface{}{"claimed_by": "worker-b"})
	if second["claimed"] != true {
		t.Fatalf("second claim = %#v", second)
	}
	reclaimed := second["intent"].(map[string]interface{})
	if reclaimed["id"] != intentID || reclaimed["claimed_by"] != "worker-b" {
		t.Fatalf("reclaimed intent = %#v", reclaimed)
	}
	explorationToolError(t, server, ctx, builtin.ToolUpdateExplorationIntent, map[string]interface{}{
		"intent_id": intentID, "claimed_by": "worker-a", "status": "completed", "result": "stale",
	}, "different worker")
	done := callExplorationTool(t, server, ctx, builtin.ToolUpdateExplorationIntent, map[string]interface{}{
		"intent_id": intentID, "claimed_by": "worker-b", "status": "completed", "result": "reclaimed and finished",
	})
	if done["intent"].(map[string]interface{})["status"] != exploration.StatusCompleted {
		t.Fatalf("completed = %#v", done)
	}
}

func TestExplorationToolsPrerequisitePlanningAndFactRevocation(t *testing.T) {
	server, ctx, db, proj, _ := newExplorationToolEnv(t, true, nil)
	if _, err := db.UpsertProjectFact(&database.ProjectFact{
		ProjectID: proj.ID, FactKey: "target-auth", Category: "target",
		Summary: "Login requires MFA", Confidence: "confirmed",
	}); err != nil {
		t.Fatal(err)
	}

	base := callExplorationTool(t, server, ctx, builtin.ToolAddExplorationIntent, map[string]interface{}{
		"title": "Confirm auth model", "required_fact_keys": []interface{}{"target-auth"},
	})["intent"].(map[string]interface{})
	baseID := base["id"].(string)
	if required, _ := base["required_fact_keys"].([]interface{}); len(required) != 1 || required[0] != "target-auth" {
		t.Fatalf("base required_fact_keys = %#v", base["required_fact_keys"])
	}
	dependent := callExplorationTool(t, server, ctx, builtin.ToolAddExplorationIntent, map[string]interface{}{
		"title": "Probe MFA bypass", "blocked_by": []interface{}{baseID},
	})["intent"].(map[string]interface{})
	dependentID := dependent["id"].(string)
	if blockedBy, _ := dependent["blocked_by"].([]interface{}); len(blockedBy) != 1 || blockedBy[0] != baseID {
		t.Fatalf("dependent blocked_by = %#v", dependent["blocked_by"])
	}
	alternate := callExplorationTool(t, server, ctx, builtin.ToolAddExplorationIntent, map[string]interface{}{
		"title": "Alternate bypass path", "any_of": []interface{}{dependentID},
	})["intent"].(map[string]interface{})
	alternateID := alternate["id"].(string)

	first := callExplorationTool(t, server, ctx, builtin.ToolClaimExplorationIntent, map[string]interface{}{"claimed_by": "worker-a"})
	if first["claimed"] != true || first["intent"].(map[string]interface{})["id"] != baseID {
		t.Fatalf("first claim = %#v", first)
	}
	blocked := callExplorationTool(t, server, ctx, builtin.ToolClaimExplorationIntent, map[string]interface{}{"claimed_by": "worker-b"})
	if blocked["claimed"] != false || blocked["intent"] != nil || blocked["pending"].(float64) != 2 || blocked["ready"].(float64) != 0 || blocked["blocked"].(float64) != 2 {
		t.Fatalf("blocked claim = %#v", blocked)
	}
	if note, _ := blocked["note"].(string); !strings.Contains(note, "blocked") {
		t.Fatalf("blocked note = %q", note)
	}
	blockedReasons, _ := blocked["blocked_reasons"].(map[string]interface{})
	if len(blockedReasons) != 2 {
		t.Fatalf("blocked_reasons = %#v", blocked["blocked_reasons"])
	}
	dependentReasons, _ := blockedReasons[dependentID].([]interface{})
	if len(dependentReasons) != 1 || dependentReasons[0] != exploration.ReasonBlockedByPrefix+baseID+":claimed" {
		t.Fatalf("dependent reasons = %#v", blockedReasons[dependentID])
	}

	callExplorationTool(t, server, ctx, builtin.ToolUpdateExplorationIntent, map[string]interface{}{
		"intent_id": baseID, "claimed_by": "worker-a", "status": "completed", "result": "MFA confirmed",
	})
	second := callExplorationTool(t, server, ctx, builtin.ToolClaimExplorationIntent, map[string]interface{}{"claimed_by": "worker-b"})
	if second["claimed"] != true || second["intent"].(map[string]interface{})["id"] != dependentID {
		t.Fatalf("dependent claim = %#v", second)
	}
	callExplorationTool(t, server, ctx, builtin.ToolUpdateExplorationIntent, map[string]interface{}{
		"intent_id": dependentID, "claimed_by": "worker-b", "status": "completed", "result": "no bypass observed",
	})
	readyGraph := callExplorationTool(t, server, ctx, builtin.ToolGetExplorationGraph, map[string]interface{}{})
	if ready := readyGraph["ready_intents"].([]interface{}); len(ready) != 1 || ready[0] != alternateID {
		t.Fatalf("ready before revoke = %#v", readyGraph["ready_intents"])
	}
	if invalidated := readyGraph["invalidated_intents"].([]interface{}); len(invalidated) != 0 {
		t.Fatalf("invalidated before revoke = %#v", readyGraph["invalidated_intents"])
	}

	if err := db.DeprecateProjectFact(proj.ID, "target-auth"); err != nil {
		t.Fatal(err)
	}
	revokedGraph := callExplorationTool(t, server, ctx, builtin.ToolGetExplorationGraph, map[string]interface{}{})
	if ready := revokedGraph["ready_intents"].([]interface{}); len(ready) != 0 {
		t.Fatalf("ready after revoke = %#v", ready)
	}
	blockedIDs := revokedGraph["blocked_intents"].([]interface{})
	if len(blockedIDs) != 1 || blockedIDs[0] != alternateID {
		t.Fatalf("blocked after revoke = %#v", blockedIDs)
	}
	invalidatedIDs := revokedGraph["invalidated_intents"].([]interface{})
	if len(invalidatedIDs) != 2 {
		t.Fatalf("invalidated after revoke = %#v", invalidatedIDs)
	}
	reasons := revokedGraph["intent_reasons"].(map[string]interface{})
	baseReasons := reasons[baseID].([]interface{})
	if len(baseReasons) != 1 || baseReasons[0] != exploration.ReasonRequiredFactRevokedPrefix+"target-auth" {
		t.Fatalf("base reasons = %#v", reasons[baseID])
	}
	noReady := callExplorationTool(t, server, ctx, builtin.ToolClaimExplorationIntent, map[string]interface{}{"claimed_by": "worker-c"})
	if noReady["claimed"] != false || noReady["pending"].(float64) != 1 || noReady["blocked"].(float64) != 1 {
		t.Fatalf("claim after revoke = %#v", noReady)
	}

	if err := db.RestoreProjectFact(proj.ID, "target-auth", "confirmed"); err != nil {
		t.Fatal(err)
	}
	restoredGraph := callExplorationTool(t, server, ctx, builtin.ToolGetExplorationGraph, map[string]interface{}{})
	if invalidated := restoredGraph["invalidated_intents"].([]interface{}); len(invalidated) != 0 {
		t.Fatalf("invalidated after restore = %#v", invalidated)
	}
	if note, _ := restoredGraph["note"].(string); !strings.Contains(note, "not proof") || !strings.Contains(note, "derived") {
		t.Fatalf("restored graph note = %q", note)
	}
	restoredClaim := callExplorationTool(t, server, ctx, builtin.ToolClaimExplorationIntent, map[string]interface{}{"claimed_by": "worker-c"})
	if restoredClaim["claimed"] != true || restoredClaim["intent"].(map[string]interface{})["id"] != alternateID {
		t.Fatalf("claim after restore = %#v", restoredClaim)
	}
}

func TestExplorationToolsRejectInvalidPrerequisites(t *testing.T) {
	server, ctx, _, _, _ := newExplorationToolEnv(t, true, nil)
	goalID := callExplorationTool(t, server, ctx, builtin.ToolRecordExplorationNode, map[string]interface{}{
		"kind": "goal", "title": "goal",
	})["node"].(map[string]interface{})["id"].(string)
	firstID := callExplorationTool(t, server, ctx, builtin.ToolAddExplorationIntent, map[string]interface{}{
		"title": "first",
	})["intent"].(map[string]interface{})["id"].(string)

	explorationToolError(t, server, ctx, builtin.ToolAddExplorationIntent, map[string]interface{}{
		"title": "x", "blocked_by": firstID,
	}, "blocked_by must be an array of strings")
	explorationToolError(t, server, ctx, builtin.ToolAddExplorationIntent, map[string]interface{}{
		"title": "x", "blocked_by": []interface{}{42},
	}, "blocked_by[0] must be a string")
	explorationToolError(t, server, ctx, builtin.ToolAddExplorationIntent, map[string]interface{}{
		"title": "x", "blocked_by": []interface{}{" "},
	}, "blocked_by[0] must not be empty")
	tooMany := make([]interface{}, 0, exploration.MaxPrerequisitesPerIntent+1)
	for i := 0; i <= exploration.MaxPrerequisitesPerIntent; i++ {
		tooMany = append(tooMany, firstID)
	}
	explorationToolError(t, server, ctx, builtin.ToolAddExplorationIntent, map[string]interface{}{
		"title": "x", "blocked_by": tooMany,
	}, "at most 20 entries")
	explorationToolError(t, server, ctx, builtin.ToolAddExplorationIntent, map[string]interface{}{
		"title": "x", "blocked_by": []interface{}{"missing"},
	}, "not found in current task graph")
	explorationToolError(t, server, ctx, builtin.ToolAddExplorationIntent, map[string]interface{}{
		"title": "x", "blocked_by": []interface{}{goalID},
	}, "is not an intent")
	explorationToolError(t, server, ctx, builtin.ToolAddExplorationIntent, map[string]interface{}{
		"title": "x", "required_fact_keys": []interface{}{"missing-fact"},
	}, "not found in project")
	explorationToolError(t, server, ctx, builtin.ToolAddExplorationIntent, map[string]interface{}{
		"title": "x", "blocked_by": []interface{}{firstID}, "any_of": []interface{}{firstID},
	}, "cannot both contain")
}
