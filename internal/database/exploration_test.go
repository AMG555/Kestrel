package database

import (
	"fmt"
	"path/filepath"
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
