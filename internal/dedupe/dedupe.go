// Package dedupe is a deterministic, non-LLM near-duplicate analyzer over a
// report's findings.
//
// An exact fingerprint (see report.FindingFingerprint) catches a finding that was
// recorded twice with the very same fields. It misses the far more common case:
// the same underlying issue described twice with a paraphrased title, a
// slightly different payload, or one extra paragraph of "evidence". Dedupe reads
// only the finding's recorded shape — title, weakness, target, evidence and
// reproduction — and groups findings that describe the same issue into clusters,
// each with a representative and the similarity score that placed a member.
//
// Two properties are deliberate and load-bearing:
//
//   - It never suppresses, merges or mutates a finding. Clustering is an
//     annotation a reader acts on; every finding is still counted and still
//     exported. The arithmetic is exposed (score + reasons) so it can be audited.
//   - It is deterministic. The same finding set always produces the same
//     clusters, members and scores, so a report is reproducible and the output
//     is trivially testable. It needs no model and no network.
//
// An optional Adjudicator can supply a second opinion on the ambiguous band
// (pairs that are similar but not similar enough to merge confidently) — this is
// the seam an LLM-backed judge plugs into. The deterministic threshold is still
// the arbiter of the confident band, and an adjudicator error leaves the
// deterministic decision in place, so the analyzer never depends on a model.
package dedupe

import (
	"fmt"
	"net/url"
	"sort"
	"strings"
	"unicode"
)

// DefaultThreshold is the similarity at or above which two findings are treated
// as the same issue without asking an adjudicator. It is deliberately
// conservative: a wrong merge mislabels a real finding, so the bar is high and
// the score that cleared it is always reported.
const DefaultThreshold = 0.62

// DefaultCandidateFloorRatio is the fraction of the threshold at or above which
// a pair is offered to an Adjudicator. A pair below this floor is never merged.
const DefaultCandidateFloorRatio = 0.6

// Finding is the recorded shape the analyzer reads. Every field is optional; a
// finding with only a title still scores against another title.
type Finding struct {
	ID           string
	Title        string
	Type         string
	CWE          string
	Target       string
	Evidence     string
	Reproduction string
	Severity     string
	Status       string
}

// Options configures an analysis. The zero value is a working deterministic
// analyzer.
type Options struct {
	// Threshold is the confident-merge similarity (0-1). 0 uses
	// DefaultThreshold.
	Threshold float64
	// CandidateFloor is the lower bound at which an Adjudicator is consulted.
	// 0 derives it from the threshold.
	CandidateFloor float64
	// Adjudicator is an optional second opinion on the ambiguous band. nil means
	// the deterministic threshold decides every pair.
	Adjudicator Adjudicator
	// IncludeCandidates records every near-duplicate pair the clustering left
	// apart, so a caller (e.g. a model judge) can adjudicate them. It is off by
	// default because it is O(n^2).
	IncludeCandidates bool
}

func (o Options) threshold() float64 {
	if o.Threshold <= 0 || o.Threshold > 1 {
		return DefaultThreshold
	}
	return o.Threshold
}

func (o Options) candidateFloor(th float64) float64 {
	if o.CandidateFloor <= 0 || o.CandidateFloor >= th {
		return th * DefaultCandidateFloorRatio
	}
	return o.CandidateFloor
}

// Adjudicator decides whether two similar-but-not-confident findings describe
// the same issue. It must not mutate anything; returning an error means "do not
// merge", so a failed model call can never manufacture a duplicate.
type Adjudicator interface {
	Same(a, b Finding) (bool, error)
}

// FuncAdjudicator adapts a function to an Adjudicator.
type FuncAdjudicator func(a, b Finding) (bool, error)

// Same implements Adjudicator.
func (f FuncAdjudicator) Same(a, b Finding) (bool, error) { return f(a, b) }

// Decision is the closed verdict for one candidate pair.
type Decision string

const (
	// DecisionDuplicate means the pair is treated as the same issue.
	DecisionDuplicate Decision = "duplicate"
	// DecisionDistinct means the pair is treated as different issues.
	DecisionDistinct Decision = "distinct"
)

// Member is one finding's placement inside a cluster.
type Member struct {
	Finding Finding
	// Score is the similarity to the cluster representative (1 for the
	// representative itself), in 0-1.
	Score float64
	// Reasons are the human-readable contributions to the score.
	Reasons []string
	// Adjudicated is true when an Adjudicator (not the threshold) placed this
	// member in the cluster.
	Adjudicated bool
}

// Cluster is a set of findings that describe the same underlying issue.
type Cluster struct {
	// Representative is the cluster's canonical (lowest-id) member. It is a
	// convenience anchor, not a better finding.
	Representative Finding
	// Members includes the representative first, then the other members.
	Members []Member
}

// Candidate is a near-duplicate pair the clustering left apart, offered so a
// caller can adjudicate it. A Score at or above the threshold means the pair is
// confidently the same issue but greedy clustering anchored each to a different
// representative; below the threshold it is the ambiguous band.
type Candidate struct {
	A       Finding
	B       Finding
	Score   float64
	Reasons []string
}

// Result is the deterministic outcome of an analysis.
type Result struct {
	Findings int
	// Compared counts the pairwise comparisons performed.
	Compared int
	// Clusters holds every group with two or more members, ordered by size
	// (largest first) then by representative id.
	Clusters []Cluster
	// Singletons holds the findings that matched no other finding, in canonical
	// id order.
	Singletons []Finding
	// Candidates holds the near-duplicate pairs left apart, when requested.
	Candidates []Candidate
}

// DuplicateFindings is the number of findings a reader could collapse (every
// member after the first in each cluster).
func (r Result) DuplicateFindings() int {
	total := 0
	for _, c := range r.Clusters {
		if len(c.Members) > 1 {
			total += len(c.Members) - 1
		}
	}
	return total
}

// Analyze groups near-duplicate findings. It is a pure function: the same input
// and options always yield the same result, and it never mutates a finding.
func Analyze(findings []Finding, opts Options) Result {
	th := opts.threshold()
	floor := opts.candidateFloor(th)

	result := Result{Findings: len(findings)}
	if len(findings) == 0 {
		return result
	}

	// Canonical processing order: by id, then by original position so the order
	// is total even if ids collide. The representative is the first member in
	// this order.
	order := make([]int, len(findings))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(i, j int) bool {
		a, b := findings[order[i]], findings[order[j]]
		if a.ID != b.ID {
			return a.ID < b.ID
		}
		return false
	})

	type builder struct {
		anchor  int
		members []Member
	}
	var builders []*builder

	// clusterOf maps a finding's original index to the builder it joined, so the
	// candidate pass can tell a co-clustered pair from one left apart.
	clusterOf := make([]int, len(findings))
	for i := range clusterOf {
		clusterOf[i] = -1
	}

	for _, idx := range order {
		f := findings[idx]
		best := -1
		bestScore := 0.0
		var bestReasons []string
		bestAdjudicated := false

		for bi, b := range builders {
			score, reasons := Similarity(findings[b.anchor], f)
			result.Compared++
			decision, adjudicated := decide(score, th, floor, opts.Adjudicator, findings[b.anchor], f)
			if decision != DecisionDuplicate {
				continue
			}
			if best < 0 || score > bestScore {
				best = bi
				bestScore = score
				bestReasons = reasons
				bestAdjudicated = adjudicated
			}
		}

		if best < 0 {
			builders = append(builders, &builder{anchor: idx, members: []Member{{
				Finding: f,
				Score:   1,
				Reasons: []string{"representative of this cluster"},
			}}})
			clusterOf[idx] = len(builders) - 1
			continue
		}
		builders[best].members = append(builders[best].members, Member{
			Finding:     f,
			Score:       round4(bestScore),
			Reasons:     bestReasons,
			Adjudicated: bestAdjudicated,
		})
		clusterOf[idx] = best
	}

	for _, b := range builders {
		if len(b.members) < 2 {
			result.Singletons = append(result.Singletons, b.members[0].Finding)
			continue
		}
		result.Clusters = append(result.Clusters, Cluster{
			Representative: findings[b.anchor],
			Members:        b.members,
		})
	}

	// Deterministic cluster order: larger clusters first, then by representative
	// id.
	sort.SliceStable(result.Clusters, func(i, j int) bool {
		if len(result.Clusters[i].Members) != len(result.Clusters[j].Members) {
			return len(result.Clusters[i].Members) > len(result.Clusters[j].Members)
		}
		return result.Clusters[i].Representative.ID < result.Clusters[j].Representative.ID
	})

	if opts.IncludeCandidates {
		result.Candidates = candidates(findings, clusterOf, floor)
	}
	return result
}

// candidates returns the near-duplicate pairs the clustering left apart, ordered
// by score then id. A pair already in the same cluster is not a candidate.
func candidates(findings []Finding, clusterOf []int, floor float64) []Candidate {
	var out []Candidate
	for i := 0; i < len(findings); i++ {
		for j := i + 1; j < len(findings); j++ {
			if clusterOf[i] == clusterOf[j] {
				continue
			}
			score, reasons := Similarity(findings[i], findings[j])
			if score < floor {
				continue
			}
			out = append(out, Candidate{A: findings[i], B: findings[j], Score: score, Reasons: reasons})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		if out[i].A.ID != out[j].A.ID {
			return out[i].A.ID < out[j].A.ID
		}
		return out[i].B.ID < out[j].B.ID
	})
	return out
}

// decide applies the deterministic threshold, consulting the adjudicator only in
// the ambiguous band. It reports whether the adjudicator made the call.
func decide(score, th, floor float64, adj Adjudicator, a, b Finding) (Decision, bool) {
	if score >= th {
		return DecisionDuplicate, false
	}
	if adj != nil && score >= floor {
		same, err := adj.Same(a, b)
		if err == nil {
			if same {
				return DecisionDuplicate, true
			}
			return DecisionDistinct, true
		}
	}
	return DecisionDistinct, false
}

// Similarity scores how likely two findings describe the same issue, in 0-1,
// with the reasons that moved the score. It is symmetric and pure.
//
// The lexical term blends a token overlap (catches a reworded sentence that
// keeps the same nouns) with a word 3-gram overlap (catches a copied sentence),
// and the structural terms recognize the strong signals — same weakness, same
// target — that a paraphrase alone would miss. A finding pair that shares a
// weakness and a target but no wording is the ambiguous band an Adjudicator
// exists to resolve.
func Similarity(a, b Finding) (score float64, reasons []string) {
	titleScore := lexical(a.Title, b.Title)
	reasons = []string{fmt.Sprintf("title similarity %.2f", round4(titleScore))}

	evA, evB := evidenceText(a), evidenceText(b)
	score = titleScore
	if evA != "" && evB != "" {
		evScore := lexical(evA, evB)
		score = 0.5*titleScore + 0.5*evScore
		reasons = append(reasons, fmt.Sprintf("evidence similarity %.2f", round4(evScore)))
	}

	hostA, hostB := targetHost(a.Target), targetHost(b.Target)
	pathA, pathB := targetPath(a.Target), targetPath(b.Target)
	differentPath := pathA != "" && pathB != "" && pathA != pathB
	if hostA != "" && hostB != "" {
		switch {
		case normalize(a.Target) == normalize(b.Target):
			score = clamp01(score + 0.18)
			reasons = append(reasons, "same target")
		case hostA == hostB && differentPath:
			// Different endpoints on one host are separate findings even when a
			// page template makes their titles and evidence boilerplate similar.
			score *= 0.4
			reasons = append(reasons, "same host, different path")
		case hostA == hostB:
			score = clamp01(score + 0.06)
			reasons = append(reasons, "same host")
		default:
			score *= 0.5
			reasons = append(reasons, "different target host")
		}
	} else if differentPath && (hostA == "" || hostB == "") {
		// Relative endpoints (/a versus /b) are distinct paths too.
		score *= 0.4
		reasons = append(reasons, "different path")
	}

	if weakA, weakB := weakness(a), weakness(b); weakA != "" && weakB != "" {
		if strings.EqualFold(weakA, weakB) {
			score = clamp01(score + 0.12)
			reasons = append(reasons, "same weakness "+weakA)
		} else {
			score *= 0.6
			reasons = append(reasons, "different weakness")
		}
	}
	return round4(clamp01(score)), reasons
}

// lexical blends token-set and word 3-gram overlap of two strings, in 0-1.
func lexical(a, b string) float64 {
	return 0.6*jaccard(tokenSet(a), tokenSet(b)) + 0.4*jaccard(shingles(a), shingles(b))
}

func tokenSet(s string) map[string]struct{} {
	out := make(map[string]struct{})
	for _, t := range strings.Fields(normalize(s)) {
		out[t] = struct{}{}
	}
	return out
}

// Shingle returns the normalized word 3-gram set of a piece of text, exposed for
// callers that want the same tokenization.
func Shingle(s string) map[string]struct{} { return shingles(s) }

func shingles(s string) map[string]struct{} {
	tokens := strings.Fields(normalize(s))
	out := make(map[string]struct{})
	const n = 3
	if len(tokens) < n {
		for _, t := range tokens {
			out[t] = struct{}{}
		}
		return out
	}
	for i := 0; i+n <= len(tokens); i++ {
		out[strings.Join(tokens[i:i+n], " ")] = struct{}{}
	}
	return out
}

func jaccard(a, b map[string]struct{}) float64 {
	if len(a) == 0 && len(b) == 0 {
		return 0
	}
	inter := 0
	for k := range a {
		if _, ok := b[k]; ok {
			inter++
		}
	}
	union := len(a) + len(b) - inter
	if union == 0 {
		return 0
	}
	return float64(inter) / float64(union)
}

// normalize lowercases and reduces text to space-separated alphanumeric tokens.
func normalize(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range strings.ToLower(s) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
			continue
		}
		b.WriteByte(' ')
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

func evidenceText(f Finding) string {
	parts := make([]string, 0, 2)
	if s := strings.TrimSpace(f.Evidence); s != "" {
		parts = append(parts, s)
	}
	if s := strings.TrimSpace(f.Reproduction); s != "" {
		parts = append(parts, s)
	}
	return strings.Join(parts, "\n")
}

func weakness(f Finding) string {
	return strings.TrimSpace(firstNonEmpty(f.CWE, f.Type))
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// targetHost extracts a comparable host from a target that may be a URL, a bare
// host, or a path. It is normalized to lower case.
func targetHost(target string) string {
	t := strings.TrimSpace(strings.ToLower(target))
	if t == "" {
		return ""
	}
	if u, err := url.Parse(t); err == nil && u.Host != "" {
		return u.Host
	}
	t = strings.TrimPrefix(t, "//")
	if i := strings.IndexAny(t, "/?#"); i >= 0 {
		t = t[:i]
	}
	return strings.TrimSpace(t)
}

// targetPath extracts a comparable endpoint path from a URL, bare
// host/path, or leading-slash path. Query and fragment are ignored; a target
// without a recognizable path yields "".
func targetPath(target string) string {
	t := strings.TrimSpace(target)
	if t == "" {
		return ""
	}
	if strings.Contains(t, "://") {
		if u, err := url.Parse(t); err == nil {
			t = u.Path
		} else {
			return ""
		}
	} else {
		t = strings.TrimPrefix(t, "//")
		if strings.HasPrefix(t, "/") {
			// already a path
		} else if i := strings.IndexAny(t, "/?#"); i > 0 {
			t = t[i:]
		} else {
			return ""
		}
	}
	if i := strings.IndexAny(t, "?#"); i >= 0 {
		t = t[:i]
	}
	if t == "" || !strings.HasPrefix(t, "/") {
		return ""
	}
	// Keep path comparison case-sensitive: HTTP paths may be case-sensitive
	// even though host comparison is not.
	t = strings.TrimRight(t, "/")
	if t == "" {
		return "/"
	}
	return t
}

func clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

func round4(v float64) float64 {
	return float64(int64(v*10000+0.5)) / 10000
}
