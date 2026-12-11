package bench

import (
	"fmt"
	"sort"
	"strings"
)

// metricNames are the tracked figures, in report order. Higher is better for
// every one of them.
var metricNames = []string{"precision", "recall", "f1"}

// Regression is one corpus metric that fell below its recorded baseline. A
// benchmark "regresses" when a figure drops by more than the allowed tolerance;
// the tolerance exists so a rounding wobble is not a failure, never so a real
// loss can be hidden.
type Regression struct {
	Corpus   string  `json:"corpus"`
	Metric   string  `json:"metric"`
	Baseline float64 `json:"baseline"`
	Current  float64 `json:"current"`
	Delta    float64 `json:"delta"`
}

// String renders a regression as one line for a CLI report.
func (r Regression) String() string {
	return fmt.Sprintf("%s %s: %.4f -> %.4f (%.4f)", r.Corpus, r.Metric, r.Baseline, r.Current, r.Delta)
}

// Comparison is the outcome of comparing a run against a baseline.
type Comparison struct {
	// Regressions are the metrics that dropped below the baseline. Their order
	// is stable (corpus, then metric name).
	Regressions []Regression `json:"regressions,omitempty"`
	// Added names a corpus present now that the baseline has no entry for; it
	// cannot regress but is worth surfacing.
	Added []string `json:"added,omitempty"`
	// Removed names a corpus the baseline tracked that is no longer run.
	Removed []string `json:"removed,omitempty"`
}

// Regressed reports whether the comparison found any regression.
func (c Comparison) Regressed() bool { return len(c.Regressions) > 0 }

// Compare returns every metric that regressed from base to current beyond
// tolerance. A corpus the baseline tracked but the current run no longer runs is
// treated as a total regression (0 against its baseline figure), because a
// dropped corpus silently stops tracking. A corpus with no baseline is not a
// regression.
func Compare(base, current *Report, tolerance float64) Comparison {
	var out Comparison
	if tolerance < 0 {
		tolerance = 0
	}
	if base == nil || current == nil {
		return out
	}

	cur := make(map[string]CorpusResult, len(current.Corpora))
	for _, c := range current.Corpora {
		cur[c.Corpus] = c
	}
	baseNames := make(map[string]bool, len(base.Corpora))
	for _, b := range base.Corpora {
		baseNames[b.Corpus] = true
	}
	for _, c := range current.Corpora {
		if !baseNames[c.Corpus] {
			out.Added = append(out.Added, c.Corpus)
		}
	}

	for _, b := range base.Corpora {
		c, ok := cur[b.Corpus]
		if !ok {
			out.Removed = append(out.Removed, b.Corpus)
		}
		for _, metric := range metricNames {
			baseVal := metricValue(b.Metrics, metric)
			curVal := 0.0
			if ok {
				curVal = metricValue(c.Metrics, metric)
			}
			if curVal < baseVal-tolerance {
				out.Regressions = append(out.Regressions, Regression{
					Corpus:   b.Corpus,
					Metric:   metric,
					Baseline: baseVal,
					Current:  curVal,
					Delta:    round4(curVal - baseVal),
				})
			}
		}
	}

	sort.Slice(out.Regressions, func(i, j int) bool {
		if out.Regressions[i].Corpus != out.Regressions[j].Corpus {
			return out.Regressions[i].Corpus < out.Regressions[j].Corpus
		}
		return out.Regressions[i].Metric < out.Regressions[j].Metric
	})
	sort.Strings(out.Added)
	sort.Strings(out.Removed)
	return out
}

func metricValue(m Metrics, name string) float64 {
	switch name {
	case "precision":
		return m.Precision
	case "recall":
		return m.Recall
	case "f1":
		return m.F1
	default:
		return 0
	}
}

// CorpusInfo is the serializable description of a corpus, without the stage
// closure, so `kestrel bench list` can print the shipped corpora.
type CorpusInfo struct {
	Name        string `json:"name"`
	Version     string `json:"version"`
	Cases       int    `json:"cases"`
	Description string `json:"description"`
	Units       string `json:"unit"`
}

// CorporaInfo describes every shipped corpus.
func CorporaInfo() []CorpusInfo {
	corpora := Corpora()
	out := make([]CorpusInfo, 0, len(corpora))
	for _, c := range corpora {
		out = append(out, CorpusInfo{
			Name:        c.Name,
			Version:     c.Version,
			Cases:       len(c.Cases),
			Description: c.Description,
			Units:       unitDescription(c.Name),
		})
	}
	return out
}

func unitDescription(name string) string {
	switch name {
	case ImportCorpusName:
		return "a finding key: <title>|<target>"
	case DedupeCorpusName:
		return "an unordered duplicate pair: <id>=<id>"
	default:
		return "a scored unit key"
	}
}

// CorpusNames returns the shipped corpus names in registration order.
func CorpusNames() []string {
	return corpusNames()
}

// LookupCorpus finds a shipped corpus by name, case-insensitively.
func LookupCorpus(name string) (Corpus, bool) {
	for _, c := range Corpora() {
		if strings.EqualFold(c.Name, strings.TrimSpace(name)) {
			return c, true
		}
	}
	return Corpus{}, false
}
