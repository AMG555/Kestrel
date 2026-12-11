package multiagent

import (
	"errors"
	"path/filepath"
	"testing"

	"kestrel/internal/agentgraph"
	"kestrel/internal/config"
	"kestrel/internal/database"

	"go.uber.org/zap"
)

func newAgentGraphSnapshotDB(t *testing.T) *database.DB {
	t.Helper()
	db, err := database.NewDB(filepath.Join(t.TempDir(), "run-graph.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func TestSaveRunAgentGraphRecordsTeam(t *testing.T) {
	db := newAgentGraphSnapshotDB(t)
	subs := []config.MultiAgentSubConfig{
		{ID: "recon", Name: "Recon", BindRole: "recon"},
		{ID: "exploit", Name: "Exploit", Description: "exploitation specialist"},
	}
	if !saveRunAgentGraph(db, zap.NewNop(), "supervisor", "conv-9", "proj-1", subs) {
		t.Fatal("saveRunAgentGraph returned false")
	}
	graph, err := db.GetAgentGraph("conv-9")
	if err != nil || graph == nil {
		t.Fatalf("get: %+v err=%v", graph, err)
	}
	if graph.Orchestration != "supervisor" || graph.ProjectID != "proj-1" {
		t.Fatalf("metadata = %+v", graph)
	}
	if len(graph.Agents) != 3 {
		t.Fatalf("agents = %d, want 3: %+v", len(graph.Agents), graph.Agents)
	}
	if got := graph.Find("recon"); got == nil || got.Role != "recon" || got.ParentID != runAgentGraphRootID {
		t.Fatalf("recon = %+v", got)
	}
	if got := graph.Find("exploit"); got == nil || got.Role != "exploitation specialist" {
		t.Fatalf("exploit = %+v", got)
	}
	if !graph.Resumable() {
		t.Fatal("a fresh run graph is resumable")
	}
}

func TestSaveRunAgentGraphSkipsWhenNoDatastore(t *testing.T) {
	if saveRunAgentGraph(nil, zap.NewNop(), "deep", "conv", "proj", nil) {
		t.Fatal("a nil datastore should skip the snapshot")
	}
	db := newAgentGraphSnapshotDB(t)
	if saveRunAgentGraph(db, zap.NewNop(), "deep", "", "proj", nil) {
		t.Fatal("an empty conversation id should skip the snapshot")
	}
}

func TestFinalizeRunAgentGraphSuccessClosesTheRun(t *testing.T) {
	db := newAgentGraphSnapshotDB(t)
	if !saveRunAgentGraph(db, zap.NewNop(), "supervisor", "conv-1", "p", []config.MultiAgentSubConfig{{ID: "recon"}, {ID: "exploit"}}) {
		t.Fatal("save failed")
	}
	// Mark one child as if it were running when the run ended.
	graph, _ := db.GetAgentGraph("conv-1")
	if err := graph.SetStatus("recon", agentgraph.StatusRunning, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SaveAgentGraph(graph); err != nil {
		t.Fatal(err)
	}

	finalizeRunAgentGraph(db, zap.NewNop(), "conv-1", nil)
	graph, _ = db.GetAgentGraph("conv-1")
	if graph.Resumable() {
		t.Fatalf("a finished run should not be resumable: %+v", graph.Agents)
	}
	if got := graph.Find("coordinator"); got.Status != agentgraph.StatusCompleted {
		t.Fatalf("root = %+v", got)
	}
	if got := graph.Find("recon"); got.Status != agentgraph.StatusCompleted {
		t.Fatalf("a running child should complete: %+v", got)
	}
	if got := graph.Find("exploit"); got.Status != agentgraph.StatusStopped {
		t.Fatalf("a never-run child should be stopped: %+v", got)
	}
}

func TestFinalizeRunAgentGraphErrorCrashesRunningChildren(t *testing.T) {
	db := newAgentGraphSnapshotDB(t)
	if !saveRunAgentGraph(db, zap.NewNop(), "supervisor", "conv-2", "p", []config.MultiAgentSubConfig{{ID: "recon"}}) {
		t.Fatal("save failed")
	}
	graph, _ := db.GetAgentGraph("conv-2")
	_ = graph.SetStatus("recon", agentgraph.StatusRunning, "")
	_, _ = db.SaveAgentGraph(graph)

	finalizeRunAgentGraph(db, zap.NewNop(), "conv-2", errors.New("boom"))
	graph, _ = db.GetAgentGraph("conv-2")
	if got := graph.Find("coordinator"); got.Status != agentgraph.StatusFailed {
		t.Fatalf("root = %+v", got)
	}
	if got := graph.Find("recon"); got.Status != agentgraph.StatusCrashed {
		t.Fatalf("a running child should be crashed: %+v", got)
	}
}

func TestFinalizeRunAgentGraphKeepsBudgetPaused(t *testing.T) {
	db := newAgentGraphSnapshotDB(t)
	if !saveRunAgentGraph(db, zap.NewNop(), "deep", "conv-3", "p", []config.MultiAgentSubConfig{{ID: "recon"}}) {
		t.Fatal("save failed")
	}
	graph, _ := db.GetAgentGraph("conv-3")
	_ = graph.SetStatus("recon", agentgraph.StatusBudgetPaused, "out of budget")
	_, _ = db.SaveAgentGraph(graph)

	finalizeRunAgentGraph(db, zap.NewNop(), "conv-3", nil)
	graph, _ = db.GetAgentGraph("conv-3")
	if got := graph.Find("recon"); got.Status != agentgraph.StatusBudgetPaused {
		t.Fatalf("a budget-paused agent must stay parked: %+v", got)
	}
	if !graph.Resumable() {
		t.Fatal("a budget-paused run is resumable")
	}
}

func TestFinalizeRunAgentGraphMissingIsNoOp(t *testing.T) {
	db := newAgentGraphSnapshotDB(t)
	finalizeRunAgentGraph(db, zap.NewNop(), "absent", nil)
	finalizeRunAgentGraph(nil, zap.NewNop(), "absent", nil)
}
