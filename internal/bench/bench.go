// Package bench is Kestrel's shipped capability benchmark: a small, fixed,
// in-repo corpus of deterministic tasks, each scored by a real Kestrel stage,
// with precision/recall/F1 tracked against a recorded baseline so a regression
// is caught rather than claimed.
//
// It is deliberately not a detection benchmark. No model runs and no target is
// contacted; the corpus asks the narrower, checkable question a report's
// credibility rests on: when a scanner *has* reported a finding, does Kestrel
// carry every one of them through its deterministic stages, and invent none?
// Those two numbers — recall (nothing dropped) and precision (nothing
// fabricated) — are objective because the ground truth comes from the input
// itself, not from a model's opinion.
//
// A case is scored as a set of string units. The stage under test predicts a set
// of units; the case declares the set it should predict. A unit in both is a
// true positive, a predicted-only unit is a false positive and a want-only unit
// is a false negative. The shape of a unit is the corpus' business — a finding
// key for the import corpus, an unordered pair of finding ids for the dedupe
// corpus — so the same confusion-matrix scoring fits both.
package bench

import (
	"fmt"
	"sort"
	"strings"
)

// Schema identifies the report format so a consumer can branch on it without
// guessing.
const Schema = "kestrel-bench/1"

// Unit is one scored prediction: a stable string key. A case's ground truth is
// a set of units and a stage predicts a set of units.
type Unit = string

// Case is one benchmark item: an opaque input, the ground truth a scorer
// compares a stage's output against, and the labels that describe it.
type Case struct {
	ID     string `json:"id"`
	Corpus string `json:"corpus"`
	// Format selects the stage variant (e.g. the scanner dialect for the import
	// corpus); it is the corpus' business, not the framework's.
	Format string `json:"format,omitempty"`
	Note   string `json:"note,omitempty"`
	// Input is the raw, deterministic stage input. It is never interpreted by
	// the framework itself.
	Input string `json:"input"`
	// Want is the ground truth: every unit the stage is expected to predict.
	Want []Unit `json:"want"`
}

// Corpus is a named, versioned set of cases plus the deterministic stage that
// scores them. Corpora are compiled in so a corpus cannot drift from the code
// that reads it; bump Version when a case or its ground truth changes, so a
// tracked result is attributable to a specific corpus revision.
type Corpus struct {
	Name        string `json:"name"`
	Version     string `json:"version"`
	Description string `json:"description"`
	Cases       []Case `json:"cases"`
	// Stage turns one case's input into the units it predicts. It must be
	// deterministic and must not perform network I/O.
	Stage func(Case) ([]Unit, error)
}

// Metrics is a confusion matrix and the figures derived from it. Precision is
// the share of predictions that were expected; recall is the share of expected
// units that were predicted; F1 is their harmonic mean. A stage that predicts
// nothing and expects nothing scores 1/1/1 by convention, so an empty control
// case does not poison an aggregate.
type Metrics struct {
	TP        int     `json:"tp"`
	FP        int     `json:"fp"`
	FN        int     `json:"fn"`
	Precision float64 `json:"precision"`
	Recall    float64 `json:"recall"`
	F1        float64 `json:"f1"`
}

func newMetrics(tp, fp, fn int) Metrics {
	m := Metrics{TP: tp, FP: fp, FN: fn}
	if tp+fp == 0 {
		m.Precision = 1
	} else {
		m.Precision = float64(tp) / float64(tp+fp)
	}
	if tp+fn == 0 {
		m.Recall = 1
	} else {
		m.Recall = float64(tp) / float64(tp+fn)
	}
	if m.Precision+m.Recall == 0 {
		m.F1 = 0
	} else {
		m.F1 = 2 * m.Precision * m.Recall / (m.Precision + m.Recall)
	}
	m.Precision = round4(m.Precision)
	m.Recall = round4(m.Recall)
	m.F1 = round4(m.F1)
	return m
}

// add accumulates another confusion matrix onto m and re-derives the figures,
// so an aggregate is the micro-average over cases, not a mean of ratios.
func (m Metrics) add(other Metrics) Metrics {
	return newMetrics(m.TP+other.TP, m.FP+other.FP, m.FN+other.FN)
}

// CaseResult is one case's outcome.
type CaseResult struct {
	ID        string  `json:"id"`
	Format    string  `json:"format,omitempty"`
	Note      string  `json:"note,omitempty"`
	Predicted []Unit  `json:"predicted"`
	Want      []Unit  `json:"want"`
	Missing   []Unit  `json:"missing,omitempty"`  // false negatives
	Spurious  []Unit  `json:"spurious,omitempty"` // false positives
	Metrics   Metrics `json:"metrics"`
	// Error is set when the stage itself failed, which is scored as "predicted
	// nothing" so a broken stage shows up as a recall miss rather than a panic.
	Error string `json:"error,omitempty"`
}

// CorpusResult is one corpus' outcome and its per-case outcomes.
type CorpusResult struct {
	Corpus      string       `json:"corpus"`
	Version     string       `json:"version"`
	Description string       `json:"description,omitempty"`
	Cases       int          `json:"cases"`
	Metrics     Metrics      `json:"metrics"`
	Results     []CaseResult `json:"results"`
}

// Report is a full benchmark run. It is deterministic, so it can be committed
// as a tracked baseline and compared byte-for-byte against a later run.
type Report struct {
	Schema  string         `json:"schema"`
	Corpora []CorpusResult `json:"corpora"`
	Overall Metrics        `json:"overall"`
}

// Run scores one corpus case by case and returns its aggregate.
func Run(c Corpus) CorpusResult {
	res := CorpusResult{
		Corpus:      c.Name,
		Version:     c.Version,
		Description: c.Description,
		Cases:       len(c.Cases),
	}
	for _, cs := range c.Cases {
		cr := scoreCase(c, cs)
		res.Results = append(res.Results, cr)
		res.Metrics = res.Metrics.add(cr.Metrics)
	}
	return res
}

// RunAll scores every shipped corpus.
func RunAll() Report {
	return runCorpora(Corpora())
}

// RunNamed scores the named corpora, in the order given. An unknown name is an
// error rather than a silently empty result.
func RunNamed(names []string) (Report, error) {
	if len(names) == 0 {
		return RunAll(), nil
	}
	seen := make(map[string]bool, len(names))
	selected := make([]Corpus, 0, len(names))
	for _, name := range names {
		n := strings.ToLower(strings.TrimSpace(name))
		if n == "" || seen[n] {
			continue
		}
		c, ok := LookupCorpus(n)
		if !ok {
			return Report{}, fmt.Errorf("unknown benchmark corpus %q (want: %s)", name, strings.Join(CorpusNames(), ", "))
		}
		seen[n] = true
		selected = append(selected, c)
	}
	return runCorpora(selected), nil
}

func runCorpora(corpora []Corpus) Report {
	rep := Report{Schema: Schema, Corpora: make([]CorpusResult, 0, len(corpora))}
	for _, c := range corpora {
		cr := Run(c)
		rep.Corpora = append(rep.Corpora, cr)
		rep.Overall = rep.Overall.add(cr.Metrics)
	}
	return rep
}

func scoreCase(c Corpus, cs Case) CaseResult {
	res := CaseResult{ID: cs.ID, Format: cs.Format, Note: cs.Note}
	want := uniqueSorted(cs.Want)
	res.Want = want

	predicted, err := c.Stage(cs)
	if err != nil {
		res.Error = err.Error()
		res.Metrics = newMetrics(0, 0, len(want))
		res.Missing = append([]Unit(nil), want...)
		return res
	}
	pred := uniqueSorted(predicted)
	res.Predicted = pred

	wantSet := toSet(want)
	predSet := toSet(pred)

	var tp int
	for u := range predSet {
		if wantSet[u] {
			tp++
		} else {
			res.Spurious = append(res.Spurious, u)
		}
	}
	for u := range wantSet {
		if !predSet[u] {
			res.Missing = append(res.Missing, u)
		}
	}
	sort.Strings(res.Spurious)
	sort.Strings(res.Missing)
	res.Metrics = newMetrics(tp, len(res.Spurious), len(res.Missing))
	return res
}

func toSet(units []Unit) map[Unit]bool {
	out := make(map[Unit]bool, len(units))
	for _, u := range units {
		out[u] = true
	}
	return out
}

// uniqueSorted returns the distinct units in ascending order, so a result is
// byte-stable regardless of the order a stage happened to emit them.
func uniqueSorted(units []Unit) []Unit {
	seen := make(map[Unit]bool, len(units))
	out := make([]Unit, 0, len(units))
	for _, u := range units {
		if seen[u] {
			continue
		}
		seen[u] = true
		out = append(out, u)
	}
	sort.Strings(out)
	return out
}

func round4(v float64) float64 {
	return float64(int64(v*10000+0.5)) / 10000
}
