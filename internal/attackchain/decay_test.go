package attackchain

import (
	"testing"
	"time"

	"kestrel/internal/decay"
)

func TestAnnotateEdgeFreshnessDisabledIsInert(t *testing.T) {
	chain := &Chain{Edges: []Edge{
		{ID: "e1", Weight: 3, CreatedAt: time.Now().Add(-1000 * time.Hour)},
	}}
	AnnotateEdgeFreshness(chain, decay.Policy{}, time.Now())
	if chain.EdgeFreshness != nil {
		t.Fatalf("disabled policy should attach nothing, got %+v", chain.EdgeFreshness)
	}
	if len(chain.Edges) != 1 || chain.Edges[0].Weight != 3 {
		t.Fatal("annotation must never mutate the edges")
	}
}

func TestAnnotateEdgeFreshnessScoresSkipsAndMarksStale(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	policy := decay.Policy{
		Enabled:    true,
		HalfLife:   90 * 24 * time.Hour,
		StaleAfter: 180 * 24 * time.Hour,
	}
	chain := &Chain{Edges: []Edge{
		{ID: "fresh", Weight: 2, CreatedAt: now},
		{ID: "old", Weight: 5, CreatedAt: now.Add(-400 * 24 * time.Hour)},
		{ID: "unknown"}, // no timestamp -> no claim
	}}

	AnnotateEdgeFreshness(chain, policy, now)

	if len(chain.EdgeFreshness) != 2 {
		t.Fatalf("want 2 annotated edges (unknown timestamp skipped), got %+v", chain.EdgeFreshness)
	}
	byID := map[string]EdgeFreshness{}
	for _, f := range chain.EdgeFreshness {
		byID[f.EdgeID] = f
	}
	fresh, ok := byID["fresh"]
	if !ok {
		t.Fatal("fresh edge not annotated")
	}
	if fresh.Percent != 100 || fresh.Stale || fresh.Relevance != 1 {
		t.Fatalf("fresh edge scored wrong: %+v", fresh)
	}
	if fresh.ObservedAt != now.UTC().Format(time.RFC3339) {
		t.Fatalf("observed_at = %q, want RFC3339 of %v", fresh.ObservedAt, now)
	}
	old, ok := byID["old"]
	if !ok {
		t.Fatal("old edge not annotated")
	}
	if !old.Stale || old.Percent >= 50 || old.Relevance >= 0.5 {
		t.Fatalf("old edge should be stale and decayed: %+v", old)
	}
	if _, present := byID["unknown"]; present {
		t.Fatal("an edge without a timestamp must not be annotated")
	}

	// The edges themselves are untouched: same count, same weights.
	if len(chain.Edges) != 3 {
		t.Fatalf("edge count changed: %d", len(chain.Edges))
	}
	for _, e := range chain.Edges {
		if e.ID == "fresh" && e.Weight != 2 {
			t.Fatalf("fresh edge weight changed to %d", e.Weight)
		}
		if e.ID == "old" && e.Weight != 5 {
			t.Fatalf("old edge weight changed to %d", e.Weight)
		}
	}
}

func TestAnnotateEdgeFreshnessScoreOnlyPolicyNeverStale(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	policy := decay.Policy{Enabled: true, HalfLife: 90 * 24 * time.Hour} // no staleness threshold
	chain := &Chain{Edges: []Edge{
		{ID: "ancient", CreatedAt: now.Add(-1000 * 24 * time.Hour)},
	}}
	AnnotateEdgeFreshness(chain, policy, now)
	if len(chain.EdgeFreshness) != 1 {
		t.Fatalf("want 1 annotation, got %+v", chain.EdgeFreshness)
	}
	if chain.EdgeFreshness[0].Stale {
		t.Fatal("without a staleness threshold nothing may be marked stale")
	}
	if chain.EdgeFreshness[0].Percent >= 50 {
		t.Fatalf("ancient edge should have decayed: %+v", chain.EdgeFreshness[0])
	}
}

func TestAnnotateEdgeFreshnessNilChainIsSafe(t *testing.T) {
	AnnotateEdgeFreshness(nil, decay.Policy{Enabled: true, HalfLife: time.Hour}, time.Now())
}
