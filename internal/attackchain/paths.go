package attackchain

import (
	"container/heap"
	"sort"
	"strings"
)

// EdgeExploitability maps an attack-chain edge weight to a probability in
// [0.1, 1.0]. Weights follow the chain schema: 1-2 weak, 3-4 medium, 5-7
// strong, 8-10 very strong. Non-positive or out-of-range weights are clamped.
func EdgeExploitability(weight int) float64 {
	if weight < 1 {
		weight = 1
	}
	if weight > 10 {
		weight = 10
	}
	return float64(weight) / 10.0
}

// PathStep is a single visited node on an attack path.
type PathStep struct {
	NodeID string `json:"node_id"`
	Label  string `json:"label"`
	Type   string `json:"type"`
}

// AttackPath is a ranked entry→goal route through the chain. Probability is the
// product of edge exploitabilities along the route; Score additionally weights
// the terminal node's risk so equal-probability routes to higher-risk goals
// rank higher.
type AttackPath struct {
	Steps       []PathStep `json:"steps"`
	Probability float64    `json:"probability"`
	Score       float64    `json:"score"`
	Length      int        `json:"length"`
}

// PathOptions tunes bounded path enumeration. Zero values select defaults.
type PathOptions struct {
	MaxPaths       int
	MaxDepth       int
	MinProbability float64
	EntryTypes     []string
	GoalTypes      []string
}

// defaultGoalTypes are the node types considered worthwhile endpoints.
var defaultGoalTypes = []string{"vulnerability", "exploit"}

func (o PathOptions) withDefaults() PathOptions {
	if o.MaxPaths <= 0 {
		o.MaxPaths = 10
	}
	if o.MaxDepth <= 0 {
		o.MaxDepth = 8
	}
	if o.MinProbability <= 0 {
		o.MinProbability = 0.02
	}
	if len(o.GoalTypes) == 0 {
		o.GoalTypes = defaultGoalTypes
	}
	return o
}

const maxPathExpansions = 50000

// RankPaths enumerates the most probable entry→goal routes with a bounded
// best-first search: it expands the highest-partial-probability route first,
// prunes routes below MinProbability, never revisits a node within a route, and
// stops after MaxPaths routes or MaxDepth hops.
func RankPaths(chain *Chain, opts PathOptions) []AttackPath {
	opts = opts.withDefaults()
	if chain == nil || len(chain.Nodes) == 0 {
		return []AttackPath{}
	}

	byID := make(map[string]Node, len(chain.Nodes))
	adj := make(map[string][]Edge, len(chain.Nodes))
	indeg := make(map[string]int, len(chain.Nodes))
	for _, n := range chain.Nodes {
		byID[n.ID] = n
		indeg[n.ID] = 0
	}
	for _, e := range chain.Edges {
		if _, ok := byID[e.Source]; !ok {
			continue
		}
		if _, ok := byID[e.Target]; !ok {
			continue
		}
		adj[e.Source] = append(adj[e.Source], e)
		indeg[e.Target]++
	}

	goalSet := lowerSet(opts.GoalTypes)
	entrySet := lowerSet(opts.EntryTypes)
	isGoal := func(id string) bool {
		if len(goalSet) > 0 {
			return goalSet[strings.ToLower(byID[id].Type)]
		}
		return len(adj[id]) == 0
	}

	entries := make([]string, 0, len(chain.Nodes))
	for _, n := range chain.Nodes {
		if len(entrySet) > 0 {
			if entrySet[strings.ToLower(n.Type)] {
				entries = append(entries, n.ID)
			}
		} else if indeg[n.ID] == 0 {
			entries = append(entries, n.ID)
		}
	}
	if len(entries) == 0 {
		for _, n := range chain.Nodes {
			entries = append(entries, n.ID)
		}
	}
	sort.Strings(entries)

	pq := &pathQueue{}
	heap.Init(pq)
	for _, id := range entries {
		heap.Push(pq, &pathState{
			steps:   []PathStep{stepOf(byID[id])},
			nodeID:  id,
			prob:    1.0,
			depth:   0,
			visited: map[string]bool{id: true},
		})
	}

	results := make([]AttackPath, 0, opts.MaxPaths)
	seen := make(map[string]bool)
	expansions := 0

	for pq.Len() > 0 && len(results) < opts.MaxPaths && expansions < maxPathExpansions {
		cur := heap.Pop(pq).(*pathState)

		if isGoal(cur.nodeID) && len(cur.steps) >= 2 {
			key := pathKey(cur.steps)
			if !seen[key] {
				seen[key] = true
				results = append(results, AttackPath{
					Steps:       cur.steps,
					Probability: cur.prob,
					Score:       terminalScore(cur.prob, byID[cur.nodeID]),
					Length:      len(cur.steps),
				})
			}
			continue // a route ends at its goal
		}

		if cur.depth >= opts.MaxDepth {
			continue
		}
		for _, e := range adj[cur.nodeID] {
			if cur.visited[e.Target] {
				continue
			}
			p := cur.prob * EdgeExploitability(e.Weight)
			if p < opts.MinProbability {
				continue
			}
			expansions++
			steps := make([]PathStep, len(cur.steps)+1)
			copy(steps, cur.steps)
			steps[len(cur.steps)] = stepOf(byID[e.Target])
			visited := make(map[string]bool, len(cur.visited)+1)
			for k := range cur.visited {
				visited[k] = true
			}
			visited[e.Target] = true
			heap.Push(pq, &pathState{
				steps:   steps,
				nodeID:  e.Target,
				prob:    p,
				depth:   cur.depth + 1,
				visited: visited,
			})
		}
	}

	// Deterministic order: most probable first, then score, then path shape.
	sort.SliceStable(results, func(i, j int) bool {
		if results[i].Probability != results[j].Probability {
			return results[i].Probability > results[j].Probability
		}
		if results[i].Score != results[j].Score {
			return results[i].Score > results[j].Score
		}
		return pathKey(results[i].Steps) < pathKey(results[j].Steps)
	})
	return results
}

// AnnotatePaths computes and attaches ranked paths to a chain in place and
// returns it. It is a no-op for a nil chain.
func (c *Chain) AnnotatePaths(opts PathOptions) *Chain {
	if c == nil {
		return c
	}
	c.Paths = RankPaths(c, opts)
	return c
}

func stepOf(n Node) PathStep {
	return PathStep{NodeID: n.ID, Label: n.Label, Type: n.Type}
}

func pathKey(steps []PathStep) string {
	ids := make([]string, len(steps))
	for i, s := range steps {
		ids[i] = s.NodeID
	}
	return strings.Join(ids, "->")
}

// terminalScore weights a route's probability by the terminal node's risk.
func terminalScore(prob float64, goal Node) float64 {
	rf := 1.0
	if goal.RiskScore > 0 {
		rf = float64(goal.RiskScore) / 10.0
		if goal.RiskScore > 10 {
			rf = 1.0
		}
		if rf < 0.1 {
			rf = 0.1
		}
	}
	return prob * rf
}

func lowerSet(items []string) map[string]bool {
	if len(items) == 0 {
		return nil
	}
	set := make(map[string]bool, len(items))
	for _, it := range items {
		it = strings.ToLower(strings.TrimSpace(it))
		if it != "" {
			set[it] = true
		}
	}
	return set
}

// pathState is a partial route during best-first enumeration.
type pathState struct {
	steps   []PathStep
	nodeID  string
	prob    float64
	depth   int
	visited map[string]bool
}

// pathQueue is a max-heap on partial probability.
type pathQueue []*pathState

func (q pathQueue) Len() int            { return len(q) }
func (q pathQueue) Less(i, j int) bool  { return q[i].prob > q[j].prob }
func (q pathQueue) Swap(i, j int)       { q[i], q[j] = q[j], q[i] }
func (q *pathQueue) Push(x interface{}) { *q = append(*q, x.(*pathState)) }
func (q *pathQueue) Pop() interface{} {
	old := *q
	n := len(old)
	item := old[n-1]
	old[n-1] = nil
	*q = old[:n-1]
	return item
}
