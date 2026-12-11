package database

import (
	"path/filepath"
	"testing"
	"time"

	"go.uber.org/zap"
)

// TestLoadAttackChainEdgesCarriesCreatedAt pins the age signal an edge needs:
// every edge round-trips its weight and a recorded timestamp, so an age-based
// freshness annotation has something real to score. A missing timestamp would
// silently disable that signal, so it is asserted here.
func TestLoadAttackChainEdgesCarriesCreatedAt(t *testing.T) {
	db, err := NewDB(filepath.Join(t.TempDir(), "chain.db"), zap.NewNop())
	if err != nil {
		t.Fatalf("NewDB: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	conv, err := db.CreateConversation("chain", ConversationCreateMeta{})
	if err != nil {
		t.Fatalf("CreateConversation: %v", err)
	}
	if err := db.SaveAttackChainNode(conv.ID, "n1", "tool", "recon", "", "", 1); err != nil {
		t.Fatalf("SaveAttackChainNode: %v", err)
	}
	if err := db.SaveAttackChainNode(conv.ID, "n2", "vulnerability", "sqli", "", "", 5); err != nil {
		t.Fatalf("SaveAttackChainNode: %v", err)
	}
	if err := db.SaveAttackChainEdge(conv.ID, "e1", "n1", "n2", "leads_to", 3); err != nil {
		t.Fatalf("SaveAttackChainEdge: %v", err)
	}

	edges, err := db.LoadAttackChainEdges(conv.ID)
	if err != nil {
		t.Fatalf("LoadAttackChainEdges: %v", err)
	}
	if len(edges) != 1 {
		t.Fatalf("want 1 edge, got %d", len(edges))
	}
	edge := edges[0]
	if edge.Weight != 3 {
		t.Fatalf("weight = %d, want 3", edge.Weight)
	}
	if edge.CreatedAt.IsZero() {
		t.Fatal("created_at was not loaded: the edge-freshness signal would be silently disabled")
	}
	if delta := time.Since(edge.CreatedAt); delta > time.Minute || delta < -time.Minute {
		t.Fatalf("created_at %v is not close to now", edge.CreatedAt)
	}
}
