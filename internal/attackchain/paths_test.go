package attackchain

import (
	"math"
	"testing"
)

func pathTestChain() *Chain {
	// Two routes to a vulnerability: a short strong one and a longer weak one.
	return &Chain{
		Nodes: []Node{
			{ID: "node_1", Type: "target", Label: "Web app", RiskScore: 0},
			{ID: "node_2", Type: "tool", Label: "Port scan", RiskScore: 0},
			{ID: "node_3", Type: "tool", Label: "Dir scan", RiskScore: 0},
			{ID: "node_4", Type: "vulnerability", Label: "SQLi", RiskScore: 9},
			{ID: "node_5", Type: "vulnerability", Label: "Info leak", RiskScore: 3},
			{ID: "node_6", Type: "tool", Label: "Dead end", RiskScore: 0},
		},
		Edges: []Edge{
			{ID: "e1", Source: "node_1", Target: "node_2", Type: "leads_to", Weight: 8},
			{ID: "e2", Source: "node_2", Target: "node_4", Type: "discovers", Weight: 9},
			{ID: "e3", Source: "node_2", Target: "node_3", Type: "leads_to", Weight: 2},
			{ID: "e4", Source: "node_3", Target: "node_5", Type: "discovers", Weight: 2},
			{ID: "e5", Source: "node_1", Target: "node_6", Type: "leads_to", Weight: 10},
		},
	}
}

func TestEdgeExploitability(t *testing.T) {
	cases := map[int]float64{0: 0.1, 1: 0.1, 5: 0.5, 10: 1.0, 42: 1.0, -3: 0.1}
	for in, want := range cases {
		if got := EdgeExploitability(in); math.Abs(got-want) > 1e-9 {
			t.Fatalf("EdgeExploitability(%d) = %v, want %v", in, got, want)
		}
	}
}

func TestRankPaths_PrefersHighProbabilityRoute(t *testing.T) {
	paths := RankPaths(pathTestChain(), PathOptions{})
	if len(paths) == 0 {
		t.Fatalf("expected at least one path")
	}
	top := paths[0]
	// node_1 -> node_2 -> node_4: 0.8 * 0.9 = 0.72
	if math.Abs(top.Probability-0.72) > 1e-9 {
		t.Fatalf("top probability = %v, want 0.72 (steps %v)", top.Probability, top.Steps)
	}
	if top.Steps[len(top.Steps)-1].NodeID != "node_4" {
		t.Fatalf("top path should end at the SQLi vulnerability, got %v", top.Steps)
	}
	if top.Length != 3 {
		t.Fatalf("top length = %d, want 3", top.Length)
	}
}

func TestRankPaths_PrunesAndOrdersDescending(t *testing.T) {
	paths := RankPaths(pathTestChain(), PathOptions{MaxPaths: 10})
	for i := 1; i < len(paths); i++ {
		if paths[i-1].Probability < paths[i].Probability {
			t.Fatalf("paths not sorted by descending probability: %v", paths)
		}
	}
	// The dead-end node_6 is not a goal, so it must not appear as a path end.
	for _, p := range paths {
		if p.Steps[len(p.Steps)-1].NodeID == "node_6" {
			t.Fatalf("dead-end node should not be a path endpoint: %v", p.Steps)
		}
	}
}

func TestRankPaths_MinProbabilityPrunesWeakRoute(t *testing.T) {
	// With a high floor, the weak route (0.8*... actually node_1->node_6 is 1.0
	// but not a goal) to node_5 (0.8*0.2*0.2=0.032) is pruned.
	paths := RankPaths(pathTestChain(), PathOptions{MinProbability: 0.1})
	for _, p := range paths {
		if p.Steps[len(p.Steps)-1].NodeID == "node_5" {
			t.Fatalf("weak route should have been pruned: %v", p)
		}
	}
}

func TestRankPaths_MaxPathsBounded(t *testing.T) {
	paths := RankPaths(pathTestChain(), PathOptions{MaxPaths: 1})
	if len(paths) != 1 {
		t.Fatalf("MaxPaths=1 returned %d paths", len(paths))
	}
}

func TestRankPaths_Deterministic(t *testing.T) {
	a := RankPaths(pathTestChain(), PathOptions{})
	b := RankPaths(pathTestChain(), PathOptions{})
	if len(a) != len(b) {
		t.Fatalf("nondeterministic length")
	}
	for i := range a {
		if pathKey(a[i].Steps) != pathKey(b[i].Steps) {
			t.Fatalf("nondeterministic order at %d", i)
		}
	}
}

func TestRankPaths_GoalTypesDefaultToVulnAndExploit(t *testing.T) {
	chain := &Chain{
		Nodes: []Node{
			{ID: "node_1", Type: "target", Label: "T"},
			{ID: "node_2", Type: "exploit", Label: "RCE", RiskScore: 10},
		},
		Edges: []Edge{{ID: "e1", Source: "node_1", Target: "node_2", Type: "exploits", Weight: 7}},
	}
	paths := RankPaths(chain, PathOptions{})
	if len(paths) != 1 {
		t.Fatalf("expected 1 path, got %d", len(paths))
	}
	if math.Abs(paths[0].Probability-0.7) > 1e-9 {
		t.Fatalf("probability = %v, want 0.7", paths[0].Probability)
	}
	if math.Abs(paths[0].Score-0.7) > 1e-9 {
		t.Fatalf("score = %v, want 0.7 (risk 10 → factor 1.0)", paths[0].Score)
	}
}

func TestAnnotatePaths_EmptyChain(t *testing.T) {
	c := (&Chain{}).AnnotatePaths(PathOptions{})
	if len(c.Paths) != 0 {
		t.Fatalf("empty chain should yield no paths, got %v", c.Paths)
	}
	var nilChain *Chain
	if nilChain.AnnotatePaths(PathOptions{}) != nil {
		t.Fatalf("nil chain annotation should stay nil")
	}
}
