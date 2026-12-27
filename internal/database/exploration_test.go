package database

import (
	"fmt"
	"path/filepath"
	"sort"
	"sync"
	"testing"
	"time"

	"kestrel/internal/exploration"

	"go.uber.org/zap"
)

func newExplorationDB(t *testing.T) (*DB, string, string) {
	t.Helper()
	db, err := NewDB(filepath.Join(t.TempDir(), "exploration.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	project, err := db.CreateProject(&Project{Name: "Exploration DB"})
	if err != nil {
		t.Fatal(err)
	}
	conv, err := db.CreateConversation("task", ConversationCreateMeta{ProjectID: project.ID})
	if err != nil {
		t.Fatal(err)
	}
	return db, project.ID, conv.ID
}

func TestExplorationGraphLimitsAndClaims(t *testing.T) {
	db, projectID, convID := newExplorationDB(t)
	limits := exploration.Limits{MaxNodes: 3, MaxEdges: 1, MaxOpenIntents: 1}

	goal, err := db.SaveExplorationNode(projectID, convID, &exploration.Node{Kind: exploration.KindGoal, Title: "Goal"}, "", "", limits)
	if err != nil {
		t.Fatal(err)
	}
	intent, err := db.SaveExplorationNode(projectID, convID, &exploration.Node{Kind: exploration.KindIntent, Title: "First"}, goal.ID, exploration.EdgeSpawns, limits)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.SaveExplorationNode(projectID, convID, &exploration.Node{Kind: exploration.KindIntent, Title: "Second"}, "", "", limits); err == nil {
		t.Fatal("open intent limit not enforced")
	}
	// One edge already exists (goal -> intent), so the edge limit blocks a new link.
	fact, err := db.SaveExplorationNode(projectID, convID, &exploration.Node{Kind: exploration.KindFact, Title: "Fact"}, "", "", limits)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.LinkExplorationNodes(projectID, convID, intent.ID, fact.ID, exploration.EdgeYields, "", limits); err == nil {
		t.Fatal("edge limit not enforced")
	}
	if _, err := db.SaveExplorationNode(projectID, convID, &exploration.Node{Kind: exploration.KindHint, Title: "Over limit"}, "", "", limits); err == nil {
		t.Fatal("node limit not enforced")
	}

	claimed, err := db.ClaimExplorationIntent(projectID, convID, "worker")
	if err != nil || claimed == nil || claimed.ID != intent.ID || claimed.Status != exploration.StatusClaimed {
		t.Fatalf("claim = %#v err=%v", claimed, err)
	}
	second, err := db.ClaimExplorationIntent(projectID, convID, "worker")
	if err != nil || second != nil {
		t.Fatalf("expected empty queue, got %#v err=%v", second, err)
	}
	if _, err := db.UpdateExplorationIntent(projectID, convID, goal.ID, "worker", exploration.StatusFailed, ""); err == nil {
		t.Fatal("updated a non-intent node")
	}
	done, err := db.UpdateExplorationIntent(projectID, convID, intent.ID, "worker", exploration.StatusCompleted, "finished")
	if err != nil || done.Status != exploration.StatusCompleted || done.Result != "finished" {
		t.Fatalf("complete = %#v err=%v", done, err)
	}
	if _, err := db.UpdateExplorationIntent(projectID, convID, intent.ID, "worker", exploration.StatusFailed, "again"); err == nil {
		t.Fatal("updated a terminal intent")
	}
	// A completed intent frees open-intent capacity for another pending intent.
	if _, err := db.SaveExplorationNode(projectID, convID, &exploration.Node{Kind: exploration.KindIntent, Title: "Replacement"}, "", "", exploration.Limits{MaxNodes: 100, MaxOpenIntents: 1}); err != nil {
		t.Fatalf("capacity was not freed after completion: %v", err)
	}
}

func TestExplorationConcurrentClaimIsExclusive(t *testing.T) {
	db, projectID, convID := newExplorationDB(t)
	for i := 0; i < 6; i++ {
		if _, err := db.SaveExplorationNode(projectID, convID, &exploration.Node{
			Kind: exploration.KindIntent, Title: fmt.Sprintf("intent-%d", i),
		}, "", "", exploration.Limits{}); err != nil {
			t.Fatal(err)
		}
	}
	var wg sync.WaitGroup
	results := make(chan *exploration.Node, 6)
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			node, err := db.ClaimExplorationIntent(projectID, convID, fmt.Sprintf("worker-%d", worker))
			if err != nil {
				t.Errorf("claim: %v", err)
				return
			}
			if node != nil {
				results <- node
			}
		}(i)
	}
	wg.Wait()
	close(results)
	claimed := make(map[string]bool)
	for node := range results {
		if claimed[node.ID] {
			t.Fatalf("intent %s claimed twice", node.ID)
		}
		claimed[node.ID] = true
	}
	if len(claimed) != 6 {
		t.Fatalf("claimed %d distinct intents, want 6", len(claimed))
	}
}

func TestExplorationGraphScopingAndValidation(t *testing.T) {
	db, projectID, convID := newExplorationDB(t)
	otherConv, err := db.CreateConversation("other", ConversationCreateMeta{ProjectID: projectID})
	if err != nil {
		t.Fatal(err)
	}
	unbound, err := db.CreateConversation("unbound", ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.SaveExplorationNode(projectID, unbound.ID, &exploration.Node{Kind: exploration.KindGoal, Title: "x"}, "", "", exploration.Limits{}); err == nil {
		t.Fatal("saved node in conversation not bound to project")
	}

	// Anchors must exist and belong to the same project.
	projectFact, err := db.UpsertProjectFact(&ProjectFact{ProjectID: projectID, FactKey: "a-1", Summary: "mine", Confidence: "confirmed"})
	if err != nil {
		t.Fatal(err)
	}
	otherProject, err := db.CreateProject(&Project{Name: "Other"})
	if err != nil {
		t.Fatal(err)
	}
	foreignFact, err := db.UpsertProjectFact(&ProjectFact{ProjectID: otherProject.ID, FactKey: "b-1", Summary: "not mine", Confidence: "confirmed"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.SaveExplorationNode(projectID, convID, &exploration.Node{
		Kind: exploration.KindFact, Title: "foreign", Anchors: []exploration.Anchor{{ResourceType: exploration.AnchorFact, ResourceID: foreignFact.ID}},
	}, "", "", exploration.Limits{}); err == nil {
		t.Fatal("cross-project anchor accepted")
	}
	node, err := db.SaveExplorationNode(projectID, convID, &exploration.Node{
		Kind: exploration.KindFact, Title: "anchored", Anchors: []exploration.Anchor{{ResourceType: exploration.AnchorFact, ResourceID: projectFact.ID}},
	}, "", "", exploration.Limits{})
	if err != nil {
		t.Fatal(err)
	}

	// Parent nodes and links must stay within the same task conversation.
	goal, err := db.SaveExplorationNode(projectID, convID, &exploration.Node{Kind: exploration.KindGoal, Title: "goal"}, "", "", exploration.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	otherNode, err := db.SaveExplorationNode(projectID, otherConv.ID, &exploration.Node{Kind: exploration.KindGoal, Title: "other goal"}, "", "", exploration.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.SaveExplorationNode(projectID, convID, &exploration.Node{Kind: exploration.KindFact, Title: "cross parent"}, otherNode.ID, "", exploration.Limits{}); err == nil {
		t.Fatal("cross-task parent accepted")
	}
	if _, err := db.LinkExplorationNodes(projectID, convID, goal.ID, otherNode.ID, exploration.EdgeDerivedFrom, "", exploration.Limits{}); err == nil {
		t.Fatal("cross-task link accepted")
	}
	if _, err := db.SaveExplorationNode(projectID, convID, &exploration.Node{Kind: exploration.KindFact, Title: "x", Body: "bad", Anchors: []exploration.Anchor{{ResourceType: "asset", ResourceID: "missing"}}}, "", "", exploration.Limits{}); err == nil {
		t.Fatal("missing anchor accepted")
	}

	graph, err := db.GetExplorationGraph(projectID, convID, exploration.NodeFilter{}, 100, 100)
	if err != nil {
		t.Fatal(err)
	}
	if graph.NodeCount != 2 || len(graph.Nodes) != 2 || graph.OpenIntents != 0 {
		t.Fatalf("graph = %#v", graph)
	}
	foundAnchor := false
	for _, n := range graph.Nodes {
		if n.ID == node.ID {
			if len(n.Anchors) != 1 || n.Anchors[0].ResourceID != projectFact.ID {
				t.Fatalf("anchors = %#v", n.Anchors)
			}
			foundAnchor = true
		}
	}
	if !foundAnchor {
		t.Fatal("anchored node missing from graph")
	}
	// Filtering to another kind still reports the full task node count.
	filtered, err := db.GetExplorationGraph(projectID, convID, exploration.NodeFilter{Kind: exploration.KindGoal}, 100, 100)
	if err != nil {
		t.Fatal(err)
	}
	if filtered.NodeCount != 2 || len(filtered.Nodes) != 1 || filtered.Nodes[0].Kind != exploration.KindGoal {
		t.Fatalf("filtered graph = %#v", filtered)
	}
	if _, err := db.GetExplorationGraph(projectID, convID, exploration.NodeFilter{Kind: "bogus"}, 100, 100); err == nil {
		t.Fatal("invalid kind filter accepted")
	}
	if _, err := db.GetExplorationGraph(projectID, convID, exploration.NodeFilter{Status: "bogus"}, 100, 100); err == nil {
		t.Fatal("invalid status filter accepted")
	}
}

func TestExplorationClaimLeaseReclaimsExpiredOnlyWhenConfigured(t *testing.T) {
	db, projectID, convID := newExplorationDB(t)
	intent, err := db.SaveExplorationNode(projectID, convID, &exploration.Node{
		Kind: exploration.KindIntent, Title: "Lease holder",
	}, "", "", exploration.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	claimed, err := db.ClaimExplorationIntent(projectID, convID, "worker-a")
	if err != nil || claimed == nil || claimed.ID != intent.ID {
		t.Fatalf("initial claim = %#v err=%v", claimed, err)
	}
	// Age the claim past the lease we will test with.
	if _, err := db.Exec(`UPDATE exploration_nodes SET updated_at = ? WHERE id = ?`,
		time.Now().UTC().Add(-2*time.Minute), intent.ID); err != nil {
		t.Fatal(err)
	}
	// With no configured lease, an old claim is still exclusive.
	if got, err := db.ClaimExplorationIntent(projectID, convID, "worker-b"); err != nil || got != nil {
		t.Fatalf("unleased claim reclaimed old claim: %#v err=%v", got, err)
	}
	reclaimed, err := db.ClaimExplorationIntent(projectID, convID, "worker-b", 30*time.Second)
	if err != nil || reclaimed == nil || reclaimed.ID != intent.ID || reclaimed.ClaimedBy != "worker-b" || reclaimed.Status != exploration.StatusClaimed {
		t.Fatalf("leased reclaim = %#v err=%v", reclaimed, err)
	}
	if _, err := db.UpdateExplorationIntent(projectID, convID, intent.ID, "worker-a", exploration.StatusCompleted, "stale"); err == nil {
		t.Fatal("stale worker completed a reclaimed intent")
	}
	if _, err := db.UpdateExplorationIntent(projectID, convID, intent.ID, "worker-b", exploration.StatusCompleted, "fresh"); err != nil {
		t.Fatalf("new worker could not complete: %v", err)
	}

	// A fresh claim within its lease is not reclaimed by another worker.
	second, err := db.SaveExplorationNode(projectID, convID, &exploration.Node{
		Kind: exploration.KindIntent, Title: "Fresh lease",
	}, "", "", exploration.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ClaimExplorationIntent(projectID, convID, "worker-c", time.Hour); err != nil {
		t.Fatal(err)
	}
	if got, err := db.ClaimExplorationIntent(projectID, convID, "worker-d", time.Hour); err != nil || got != nil {
		t.Fatalf("fresh lease reclaimed: %#v err=%v", got, err)
	}
	if got, err := db.ClaimExplorationIntent(projectID, convID, "worker-d", 0); err != nil || got != nil || second.ID == "" {
		t.Fatalf("zero lease reclaimed fresh claim: %#v err=%v", got, err)
	}
}

func TestExplorationPrerequisiteStorageValidationAndRoundTrip(t *testing.T) {
	db, projectID, convID := newExplorationDB(t)
	fact, err := db.UpsertProjectFact(&ProjectFact{
		ProjectID: projectID, FactKey: "auth-fact", Category: "target",
		Summary: "MFA required", Confidence: "confirmed",
	})
	if err != nil {
		t.Fatal(err)
	}
	goal, err := db.SaveExplorationNode(projectID, convID, &exploration.Node{
		Kind: exploration.KindGoal, Title: "Goal",
	}, "", "", exploration.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	first, err := db.SaveExplorationNode(projectID, convID, &exploration.Node{
		Kind: exploration.KindIntent, Title: "First",
	}, "", "", exploration.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	second, err := db.SaveExplorationNode(projectID, convID, &exploration.Node{
		Kind: exploration.KindIntent, Title: "Second",
	}, "", "", exploration.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	dependent, err := db.SaveExplorationNode(projectID, convID, &exploration.Node{
		Kind: exploration.KindIntent, Title: "Dependent",
		BlockedBy:        []string{" " + first.ID + " ", first.ID},
		AnyOf:            []string{second.ID},
		RequiredFactKeys: []string{"auth-fact"},
	}, "", "", exploration.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if len(dependent.BlockedBy) != 1 || dependent.BlockedBy[0] != first.ID || len(dependent.AnyOf) != 1 || dependent.AnyOf[0] != second.ID || len(dependent.RequiredFactKeys) != 1 || dependent.RequiredFactKeys[0] != fact.FactKey {
		t.Fatalf("saved prerequisites = %+v", dependent)
	}

	graph, err := db.GetExplorationGraph(projectID, convID, exploration.NodeFilter{Kind: exploration.KindIntent}, 100, 100)
	if err != nil {
		t.Fatal(err)
	}
	var loaded *exploration.Node
	for _, n := range graph.Nodes {
		if n.ID == dependent.ID {
			loaded = n
		}
	}
	if loaded == nil || len(loaded.BlockedBy) != 1 || loaded.BlockedBy[0] != first.ID || len(loaded.AnyOf) != 1 || loaded.AnyOf[0] != second.ID || len(loaded.RequiredFactKeys) != 1 || loaded.RequiredFactKeys[0] != "auth-fact" {
		t.Fatalf("round-tripped node = %+v", loaded)
	}
	// The dependent intent is blocked by the pending first intent; the ready
	// derived list only includes intents in the returned, filtered view.
	if len(graph.ReadyIntents) != 2 || len(graph.BlockedIntents) != 1 || graph.BlockedIntents[0] != dependent.ID {
		t.Fatalf("derived graph = ready=%v blocked=%v reasons=%v", graph.ReadyIntents, graph.BlockedIntents, graph.IntentReasons)
	}
	if got := graph.IntentReasons[dependent.ID]; len(got) != 3 {
		t.Fatalf("dependent reasons = %#v", got)
	}

	// Cross-task intent references are refused.
	otherConv, err := db.CreateConversation("other", ConversationCreateMeta{ProjectID: projectID})
	if err != nil {
		t.Fatal(err)
	}
	foreignIntent, err := db.SaveExplorationNode(projectID, otherConv.ID, &exploration.Node{
		Kind: exploration.KindIntent, Title: "Foreign",
	}, "", "", exploration.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	// A fact from another project is not a valid prerequisite.
	otherProject, err := db.CreateProject(&Project{Name: "Other"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.UpsertProjectFact(&ProjectFact{
		ProjectID: otherProject.ID, FactKey: "foreign-fact", Summary: "not mine", Confidence: "confirmed",
	}); err != nil {
		t.Fatal(err)
	}

	for name, node := range map[string]*exploration.Node{
		"missing intent": {Kind: exploration.KindIntent, Title: "bad", BlockedBy: []string{"missing-intent"}},
		"non intent":     {Kind: exploration.KindIntent, Title: "bad", BlockedBy: []string{goal.ID}},
		"other task":     {Kind: exploration.KindIntent, Title: "bad", BlockedBy: []string{foreignIntent.ID}},
		"missing fact":   {Kind: exploration.KindIntent, Title: "bad", RequiredFactKeys: []string{"missing-fact"}},
		"foreign fact":   {Kind: exploration.KindIntent, Title: "bad", RequiredFactKeys: []string{"foreign-fact"}},
	} {
		if _, err := db.SaveExplorationNode(projectID, convID, node, "", "", exploration.Limits{}); err == nil {
			t.Fatalf("%s prerequisite accepted", name)
		}
	}

	// A fact that already exists in deprecated state is accepted at creation
	// but immediately reported as blocking (reversible when restored).
	deprecatedFact, err := db.UpsertProjectFact(&ProjectFact{
		ProjectID: projectID, FactKey: "old-fact", Summary: "old", Confidence: "tentative",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.DeprecateProjectFact(projectID, deprecatedFact.FactKey); err != nil {
		t.Fatal(err)
	}
	revokedIntent, err := db.SaveExplorationNode(projectID, convID, &exploration.Node{
		Kind: exploration.KindIntent, Title: "Needs old fact", RequiredFactKeys: []string{deprecatedFact.FactKey},
	}, "", "", exploration.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	graph, err = db.GetExplorationGraph(projectID, convID, exploration.NodeFilter{Status: exploration.StatusPending}, 100, 100)
	if err != nil {
		t.Fatal(err)
	}
	wantBlocked := []string{dependent.ID, revokedIntent.ID}
	if wantBlocked[0] > wantBlocked[1] {
		wantBlocked[0], wantBlocked[1] = wantBlocked[1], wantBlocked[0]
	}
	assertExplorationStrings(t, "pending blocked", graph.BlockedIntents, wantBlocked)
	assertExplorationStrings(t, "revoked reasons", graph.IntentReasons[revokedIntent.ID], []string{exploration.ReasonRequiredFactRevokedPrefix + deprecatedFact.FactKey})

	// Existing databases without prerequisite columns are migrated idempotently.
	if err := db.migrateExplorationNodesTable(); err != nil {
		t.Fatalf("idempotent exploration migration: %v", err)
	}
}

func TestExplorationClaimReadinessAndFactRevocationLifecycle(t *testing.T) {
	db, projectID, convID := newExplorationDB(t)
	fact, err := db.UpsertProjectFact(&ProjectFact{
		ProjectID: projectID, FactKey: "auth-fact", Category: "target",
		Summary: "MFA required", Confidence: "confirmed",
	})
	if err != nil {
		t.Fatal(err)
	}
	base, err := db.SaveExplorationNode(projectID, convID, &exploration.Node{
		Kind: exploration.KindIntent, Title: "Confirm auth model", RequiredFactKeys: []string{fact.FactKey},
	}, "", "", exploration.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	dependent, err := db.SaveExplorationNode(projectID, convID, &exploration.Node{
		Kind: exploration.KindIntent, Title: "Probe MFA bypass", BlockedBy: []string{base.ID},
	}, "", "", exploration.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	alternate, err := db.SaveExplorationNode(projectID, convID, &exploration.Node{
		Kind: exploration.KindIntent, Title: "Alternate path", AnyOf: []string{base.ID},
	}, "", "", exploration.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	goal, err := db.SaveExplorationNode(projectID, convID, &exploration.Node{
		Kind: exploration.KindGoal, Title: "Goal",
	}, "", "", exploration.Limits{})
	if err != nil {
		t.Fatal(err)
	}

	firstClaim, err := db.ClaimExplorationIntentOutcome(projectID, convID, "worker-a")
	if err != nil || firstClaim.Intent == nil || firstClaim.Intent.ID != base.ID {
		t.Fatalf("first claim = %+v err=%v", firstClaim, err)
	}
	blockedClaim, err := db.ClaimExplorationIntentOutcome(projectID, convID, "worker-b")
	if err != nil || blockedClaim.Intent != nil {
		t.Fatalf("blocked claim = %+v err=%v", blockedClaim, err)
	}
	if blockedClaim.Pending != 2 || blockedClaim.Ready != 0 || blockedClaim.Blocked != 2 {
		t.Fatalf("blocked claim counts = %+v", blockedClaim)
	}
	assertExplorationStrings(t, "dependent blocked reason", blockedClaim.BlockedReasons[dependent.ID], []string{exploration.ReasonBlockedByPrefix + base.ID + ":claimed"})
	if len(blockedClaim.BlockedReasons[alternate.ID]) < 2 {
		t.Fatalf("alternate blocked reasons = %#v", blockedClaim.BlockedReasons[alternate.ID])
	}

	if _, err := db.UpdateExplorationIntent(projectID, convID, base.ID, "worker-a", exploration.StatusCompleted, "MFA confirmed"); err != nil {
		t.Fatal(err)
	}
	// Complete the dependent intent while the required fact is still active.
	claimDependent, err := db.ClaimExplorationIntentOutcome(projectID, convID, "worker-b")
	if err != nil || claimDependent.Intent == nil || claimDependent.Intent.ID != dependent.ID {
		t.Fatalf("dependent claim = %+v err=%v", claimDependent, err)
	}
	if _, err := db.UpdateExplorationIntent(projectID, convID, dependent.ID, "worker-b", exploration.StatusCompleted, "Bypass not observed"); err != nil {
		t.Fatal(err)
	}
	graph, err := db.GetExplorationGraph(projectID, convID, exploration.NodeFilter{}, 100, 100)
	if err != nil {
		t.Fatal(err)
	}
	assertExplorationStrings(t, "ready before revoke", graph.ReadyIntents, []string{alternate.ID})
	assertExplorationStrings(t, "invalidated before revoke", graph.InvalidatedIntents, []string{})

	// Revoking the fact invalidates the completed base and transitively the
	// completed dependent intent; the pending alternate is blocked.
	if err := db.DeprecateProjectFact(projectID, fact.FactKey); err != nil {
		t.Fatal(err)
	}
	graph, err = db.GetExplorationGraph(projectID, convID, exploration.NodeFilter{}, 100, 100)
	if err != nil {
		t.Fatal(err)
	}
	assertExplorationStrings(t, "ready after revoke", graph.ReadyIntents, []string{})
	assertExplorationStrings(t, "blocked after revoke", graph.BlockedIntents, []string{alternate.ID})
	wantRevokedInvalidated := []string{base.ID, dependent.ID}
	sort.Strings(wantRevokedInvalidated)
	assertExplorationStrings(t, "invalidated after revoke", graph.InvalidatedIntents, wantRevokedInvalidated)
	assertExplorationStrings(t, "base revoke reasons", graph.IntentReasons[base.ID], []string{exploration.ReasonRequiredFactRevokedPrefix + fact.FactKey})
	assertExplorationStrings(t, "dependent revoke reasons", graph.IntentReasons[dependent.ID], []string{exploration.ReasonBlockedByPrefix + base.ID + ":invalidated"})
	assertExplorationStrings(t, "alternate revoke reasons", graph.IntentReasons[alternate.ID], []string{
		exploration.ReasonAnyOfPrefix + base.ID + ":invalidated",
		exploration.ReasonAnyOfUnsatisfied,
	})
	// A status-filtered view evaluates hidden prerequisites from the full graph.
	filtered, err := db.GetExplorationGraph(projectID, convID, exploration.NodeFilter{Status: exploration.StatusPending}, 100, 100)
	if err != nil {
		t.Fatal(err)
	}
	assertExplorationStrings(t, "filtered blocked", filtered.BlockedIntents, []string{alternate.ID})
	assertExplorationStrings(t, "filtered invalidated hidden", filtered.InvalidatedIntents, []string{})
	if got := filtered.IntentReasons[alternate.ID]; len(got) == 0 || got[0] != exploration.ReasonAnyOfPrefix+base.ID+":invalidated" {
		t.Fatalf("filtered alternate reasons = %#v", got)
	}
	// A non-intent filter returns no derived intent state.
	goalsOnly, err := db.GetExplorationGraph(projectID, convID, exploration.NodeFilter{Kind: exploration.KindGoal}, 100, 100)
	if err != nil || len(goalsOnly.Nodes) != 1 || goalsOnly.Nodes[0].ID != goal.ID || len(goalsOnly.ReadyIntents) != 0 || len(goalsOnly.BlockedIntents) != 0 || len(goalsOnly.InvalidatedIntents) != 0 {
		t.Fatalf("goal-only graph = %+v err=%v", goalsOnly, err)
	}
	noReady, err := db.ClaimExplorationIntentOutcome(projectID, convID, "worker-c")
	if err != nil || noReady.Intent != nil || noReady.Pending != 1 || noReady.Ready != 0 || noReady.Blocked != 1 {
		t.Fatalf("claim after revoke = %+v err=%v", noReady, err)
	}

	// Restoring the fact reverses invalidation without rewriting stored outcomes.
	if err := db.RestoreProjectFact(projectID, fact.FactKey, "confirmed"); err != nil {
		t.Fatal(err)
	}
	graph, err = db.GetExplorationGraph(projectID, convID, exploration.NodeFilter{}, 100, 100)
	if err != nil {
		t.Fatal(err)
	}
	assertExplorationStrings(t, "restored ready", graph.ReadyIntents, []string{alternate.ID})
	assertExplorationStrings(t, "restored blocked", graph.BlockedIntents, []string{})
	assertExplorationStrings(t, "restored invalidated", graph.InvalidatedIntents, []string{})
	claimAlternate, err := db.ClaimExplorationIntentOutcome(projectID, convID, "worker-d")
	if err != nil || claimAlternate.Intent == nil || claimAlternate.Intent.ID != alternate.ID {
		t.Fatalf("alternate claim after restore = %+v err=%v", claimAlternate, err)
	}
	if _, err := db.UpdateExplorationIntent(projectID, convID, alternate.ID, "worker-d", exploration.StatusCompleted, "alternate done"); err != nil {
		t.Fatal(err)
	}

	// Deleting a required fact key reports it as missing and invalidates the
	// completed any_of dependent as well.
	projectFact, err := db.GetProjectFactByKey(projectID, fact.FactKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteProjectFact(projectFact.ID); err != nil {
		t.Fatal(err)
	}
	graph, err = db.GetExplorationGraph(projectID, convID, exploration.NodeFilter{Kind: exploration.KindIntent}, 100, 100)
	if err != nil {
		t.Fatal(err)
	}
	wantInvalidated := []string{alternate.ID, base.ID, dependent.ID}
	sort.Strings(wantInvalidated)
	assertExplorationStrings(t, "deleted invalidated", graph.InvalidatedIntents, wantInvalidated)
	assertExplorationStrings(t, "deleted base reasons", graph.IntentReasons[base.ID], []string{exploration.ReasonRequiredFactMissingPrefix + fact.FactKey})
	assertExplorationStrings(t, "deleted alternate reasons", graph.IntentReasons[alternate.ID], []string{
		exploration.ReasonAnyOfPrefix + base.ID + ":invalidated",
		exploration.ReasonAnyOfUnsatisfied,
	})
}

func TestExplorationClaimLeaseReevaluatesPrerequisites(t *testing.T) {
	db, projectID, convID := newExplorationDB(t)
	fact, err := db.UpsertProjectFact(&ProjectFact{
		ProjectID: projectID, FactKey: "lease-fact", Summary: "required", Confidence: "confirmed",
	})
	if err != nil {
		t.Fatal(err)
	}
	intent, err := db.SaveExplorationNode(projectID, convID, &exploration.Node{
		Kind: exploration.KindIntent, Title: "Lease dependent", RequiredFactKeys: []string{fact.FactKey},
	}, "", "", exploration.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	claimed, err := db.ClaimExplorationIntentOutcome(projectID, convID, "worker-a", time.Minute)
	if err != nil || claimed.Intent == nil || claimed.Intent.ID != intent.ID {
		t.Fatalf("initial claim = %+v err=%v", claimed, err)
	}
	if _, err := db.Exec(`UPDATE exploration_nodes SET updated_at = ? WHERE id = ?`,
		time.Now().UTC().Add(-2*time.Minute), intent.ID); err != nil {
		t.Fatal(err)
	}
	if err := db.DeprecateProjectFact(projectID, fact.FactKey); err != nil {
		t.Fatal(err)
	}
	outcome, err := db.ClaimExplorationIntentOutcome(projectID, convID, "worker-b", 30*time.Second)
	if err != nil || outcome.Intent != nil || outcome.Pending != 1 || outcome.Ready != 0 || outcome.Blocked != 1 {
		t.Fatalf("expired blocked claim = %+v err=%v", outcome, err)
	}
	assertExplorationStrings(t, "expired blocked reason", outcome.BlockedReasons[intent.ID], []string{exploration.ReasonRequiredFactRevokedPrefix + fact.FactKey})
	// The expired claim was returned to pending in the same committed transaction
	// even though no ready intent could be claimed.
	stored, err := db.getExplorationNode(projectID, convID, intent.ID)
	if err != nil || stored == nil || stored.Status != exploration.StatusPending || stored.ClaimedBy != "" {
		t.Fatalf("reclaimed node = %+v err=%v", stored, err)
	}
	if err := db.RestoreProjectFact(projectID, fact.FactKey, "tentative"); err != nil {
		t.Fatal(err)
	}
	restored, err := db.ClaimExplorationIntentOutcome(projectID, convID, "worker-b", time.Minute)
	if err != nil || restored.Intent == nil || restored.Intent.ID != intent.ID || restored.Intent.ClaimedBy != "worker-b" {
		t.Fatalf("claim after restore = %+v err=%v", restored, err)
	}
}

func assertExplorationStrings(t *testing.T, label string, got, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s = %#v, want %#v", label, got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("%s = %#v, want %#v", label, got, want)
		}
	}
}

func TestExplorationClaimSkipsOlderBlockedIntent(t *testing.T) {
	db, projectID, convID := newExplorationDB(t)
	prereq, err := db.SaveExplorationNode(projectID, convID, &exploration.Node{
		Kind: exploration.KindIntent, Title: "Prerequisite",
	}, "", "", exploration.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	blocked, err := db.SaveExplorationNode(projectID, convID, &exploration.Node{
		Kind: exploration.KindIntent, Title: "Older blocked", BlockedBy: []string{prereq.ID},
	}, "", "", exploration.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	ready, err := db.SaveExplorationNode(projectID, convID, &exploration.Node{
		Kind: exploration.KindIntent, Title: "Newer ready",
	}, "", "", exploration.Limits{})
	if err != nil {
		t.Fatal(err)
	}

	first, err := db.ClaimExplorationIntentOutcome(projectID, convID, "worker-a")
	if err != nil || first.Intent == nil || first.Intent.ID != prereq.ID {
		t.Fatalf("prerequisite claim = %+v err=%v", first, err)
	}
	if first.Pending != 3 || first.Ready != 2 || first.Blocked != 1 {
		t.Fatalf("queue counts before first claim = %+v", first)
	}
	// blocked was created before ready, so a naive oldest-pending claim would
	// pick blocked; readiness must skip it and select ready instead.
	second, err := db.ClaimExplorationIntentOutcome(projectID, convID, "worker-b")
	if err != nil || second.Intent == nil || second.Intent.ID != ready.ID {
		t.Fatalf("skip-blocked claim = %+v err=%v (blocked=%s ready=%s)", second, err, blocked.ID, ready.ID)
	}
	if second.Pending != 2 || second.Ready != 1 || second.Blocked != 1 {
		t.Fatalf("queue counts before second claim = %+v", second)
	}
}

func TestExplorationPrerequisiteLegacySchemaMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy-exploration.db")
	db, err := NewDB(path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	for _, col := range []string{"blocked_by_json", "any_of_json", "required_fact_keys_json"} {
		if _, err := db.Exec(`ALTER TABLE exploration_nodes DROP COLUMN ` + col); err != nil {
			_ = db.Close()
			t.Fatalf("drop legacy %s column: %v", col, err)
		}
	}
	// Insert a legacy intent row after dropping the prerequisite columns; the
	// reopened database must migrate it with empty prerequisite lists.
	project, err := db.CreateProject(&Project{Name: "Legacy Exploration"})
	if err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	conv, err := db.CreateConversation("task", ConversationCreateMeta{ProjectID: project.ID})
	if err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	now := time.Now().UTC()
	legacyID := "legacy-intent"
	if _, err := db.Exec(
		`INSERT INTO exploration_nodes (id, project_id, conversation_id, kind, title, body, status, claimed_by, result, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		legacyID, project.ID, conv.ID, exploration.KindIntent, "Legacy intent", "", exploration.StatusPending, "", "", now, now,
	); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := NewDB(path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	for _, col := range []string{"blocked_by_json", "any_of_json", "required_fact_keys_json"} {
		var count int
		if err := reopened.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('exploration_nodes') WHERE name = ?`, col).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 1 {
			t.Fatalf("%s column present = %d, want 1 after reopening a legacy database", col, count)
		}
	}
	graph, err := reopened.GetExplorationGraph(project.ID, conv.ID, exploration.NodeFilter{}, 100, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(graph.Nodes) != 1 || graph.Nodes[0].ID != legacyID {
		t.Fatalf("legacy graph nodes = %+v", graph.Nodes)
	}
	if got := graph.Nodes[0]; len(got.BlockedBy) != 0 || len(got.AnyOf) != 0 || len(got.RequiredFactKeys) != 0 {
		t.Fatalf("legacy prerequisites = %+v", got)
	}
	assertExplorationStrings(t, "legacy ready", graph.ReadyIntents, []string{legacyID})
	claimed, err := reopened.ClaimExplorationIntentOutcome(project.ID, conv.ID, "worker")
	if err != nil || claimed.Intent == nil || claimed.Intent.ID != legacyID {
		t.Fatalf("legacy claim = %+v err=%v", claimed, err)
	}
}
