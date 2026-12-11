package attackchain

import (
	"time"

	"kestrel/internal/decay"
)

// EdgeFreshness is the age-based freshness of one attack-chain edge. Like the
// finding-level relevance signal (internal/decay), it is a separate annotation:
// it never removes an edge, changes its type or weight, and a missing timestamp
// yields no claim rather than a fabricated score. It exists because a chain
// assembled months ago and never re-driven reads exactly like one built
// yesterday.
type EdgeFreshness struct {
	EdgeID     string  `json:"edge_id"`
	ObservedAt string  `json:"observed_at,omitempty"`
	Relevance  float64 `json:"relevance"`
	Percent    int     `json:"relevance_percent"`
	Stale      bool    `json:"stale"`
}

// AnnotateEdgeFreshness fills chain.EdgeFreshness from each edge's recorded
// time under the given policy. A disabled policy is a no-op (the field stays
// nil, so it is omitted). An edge without a known timestamp is skipped: age that
// cannot be computed must not invent a warning. It is deterministic for a fixed
// policy and clock.
func AnnotateEdgeFreshness(chain *Chain, policy decay.Policy, now time.Time) {
	if chain == nil || !policy.Enabled || len(chain.Edges) == 0 {
		return
	}
	out := make([]EdgeFreshness, 0, len(chain.Edges))
	for i := range chain.Edges {
		edge := chain.Edges[i]
		if edge.CreatedAt.IsZero() {
			continue
		}
		out = append(out, EdgeFreshness{
			EdgeID:     edge.ID,
			ObservedAt: edge.CreatedAt.UTC().Format(time.RFC3339),
			Relevance:  policy.Relevance(edge.CreatedAt, now),
			Percent:    policy.Percent(edge.CreatedAt, now),
			Stale:      policy.IsStale(edge.CreatedAt, now),
		})
	}
	if len(out) > 0 {
		chain.EdgeFreshness = out
	}
}
