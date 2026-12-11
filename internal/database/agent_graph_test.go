package database

import (
	"path/filepath"
	"testing"

	"kestrel/internal/agentgraph"

	"go.uber.org/zap"
)

func newAgentGraphTestDB(t *testing.T) *DB {
	t.Helper()
	db, err := NewDB(filepath.Join(t.TempDir(), "agentgraph.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func TestSaveAgentGraphVersionsAndPreservesCreation(t *testing.T) {
	db := newAgentGraphTestDB(t)
	first, err := db.SaveAgentGraph(&agentgraph.Snapshot{
		ConversationID: "conv-1",
		ProjectID:      "proj-1",
		Orchestration:  "supervisor",
		RootID:         "coordinator",
		Agents: []agentgraph.Agent{
			{ID: "coordinator", Status: agentgraph.StatusRunning},
			{ID: "recon", ParentID: "coordinator", Status: agentgraph.StatusWaiting},
		},
	})
	if err != nil {
		t.Fatalf("save: %v", err)
	}
	if first.Version != 1 || first.CreatedAt.IsZero() {
		t.Fatalf("first save = %+v", first)
	}

	// A later save updates the same run and bumps the version, keeping CreatedAt.
	second, err := db.SaveAgentGraph(&agentgraph.Snapshot{
		ConversationID: "conv-1",
		ProjectID:      "proj-1",
		RootID:         "coordinator",
		Agents: []agentgraph.Agent{
			{ID: "coordinator", Status: agentgraph.StatusCompleted},
			{ID: "recon", ParentID: "coordinator", Status: agentgraph.StatusCompleted, Summary: "done"},
		},
	})
	if err != nil {
		t.Fatalf("re-save: %v", err)
	}
	if second.Version != 2 {
		t.Fatalf("version = %d, want 2", second.Version)
	}
	if !second.CreatedAt.Equal(first.CreatedAt) {
		t.Fatalf("creation time not preserved: %v vs %v", second.CreatedAt, first.CreatedAt)
	}

	got, err := db.GetAgentGraph("conv-1")
	if err != nil || got == nil {
		t.Fatalf("get: %+v err=%v", got, err)
	}
	if got.Resumable() {
		t.Fatalf("a completed graph should not be resumable: %+v", got.Agents)
	}
	if got.Find("recon") == nil || got.Find("recon").Summary != "done" {
		t.Fatalf("update lost: %+v", got.Find("recon"))
	}

	if missing, err := db.GetAgentGraph("nope"); err != nil || missing != nil {
		t.Fatalf("missing lookup = %+v err=%v", missing, err)
	}
}

func TestSaveAgentGraphRejectsInvalid(t *testing.T) {
	db := newAgentGraphTestDB(t)
	if _, err := db.SaveAgentGraph(&agentgraph.Snapshot{RootID: "r", Agents: []agentgraph.Agent{{ID: "r"}}}); err == nil {
		t.Fatal("a graph without a conversation id should be rejected")
	}
	if _, err := db.SaveAgentGraph(nil); err == nil {
		t.Fatal("a nil graph should be rejected")
	}
	// A graph whose root is missing fails validation.
	if _, err := db.SaveAgentGraph(&agentgraph.Snapshot{ConversationID: "c", RootID: "r", Agents: []agentgraph.Agent{{ID: "x", ParentID: "r"}}}); err == nil {
		t.Fatal("an invalid graph should be rejected")
	}
}

func TestListAndDeleteAgentGraphsAreProjectScoped(t *testing.T) {
	db := newAgentGraphTestDB(t)
	if _, err := db.SaveAgentGraph(&agentgraph.Snapshot{
		ConversationID: "c1", ProjectID: "pa", RootID: "r",
		Agents: []agentgraph.Agent{{ID: "r", Status: agentgraph.StatusRunning}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SaveAgentGraph(&agentgraph.Snapshot{
		ConversationID: "c2", ProjectID: "pb", RootID: "r",
		Agents: []agentgraph.Agent{{ID: "r", Status: agentgraph.StatusRunning}},
	}); err != nil {
		t.Fatal(err)
	}

	listA, err := db.ListAgentGraphs("pa")
	if err != nil || len(listA) != 1 || listA[0].ConversationID != "c1" {
		t.Fatalf("list pa = %+v err=%v", listA, err)
	}
	if _, err := db.ListAgentGraphs(""); err == nil {
		t.Fatal("listing without a project should fail")
	}

	removed, err := db.DeleteAgentGraph("c1")
	if err != nil || !removed {
		t.Fatalf("delete = %v err=%v", removed, err)
	}
	if again, _ := db.DeleteAgentGraph("c1"); again {
		t.Fatal("deleting a missing graph should report no removal")
	}
	if b, _ := db.GetAgentGraph("c2"); b == nil {
		t.Fatal("deleting c1 removed c2")
	}
}
