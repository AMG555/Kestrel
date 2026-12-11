package bench

import (
	"bytes"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
)

// TestShippedCorporaScorePerfectly is the regression guard: every shipped case
// must match its ground truth exactly. A drop in recall means Kestrel dropped a
// finding (or stopped merging a duplicate); a rise in false positives means it
// fabricated one (or over-merged). Either fails here before it reaches a report.
func TestShippedCorporaScorePerfectly(t *testing.T) {
	t.Parallel()
	rep := RunAll()
	if rep.Schema != Schema {
		t.Fatalf("schema = %q", rep.Schema)
	}
	if len(rep.Corpora) != 2 {
		t.Fatalf("expected 2 corpora, got %d", len(rep.Corpora))
	}
	for _, c := range rep.Corpora {
		if c.Metrics.Precision != 1 || c.Metrics.Recall != 1 || c.Metrics.F1 != 1 {
			t.Errorf("corpus %s is not perfect: %+v", c.Corpus, c.Metrics)
		}
		for _, r := range c.Results {
			if r.Error != "" {
				t.Errorf("case %s: stage error: %s", r.ID, r.Error)
			}
			if len(r.Missing) != 0 || len(r.Spurious) != 0 {
				t.Errorf("case %s: missed=%v spurious=%v", r.ID, r.Missing, r.Spurious)
			}
		}
	}
	if rep.Overall.Precision != 1 || rep.Overall.Recall != 1 || rep.Overall.F1 != 1 {
		t.Errorf("overall is not perfect: %+v", rep.Overall)
	}
}

// TestBaselineIsCurrent pins the tracked results file to a fresh run, so the
// committed baseline cannot go stale: a change to a corpus or to the code it
// exercises must be accompanied by a regenerated baseline.
func TestBaselineIsCurrent(t *testing.T) {
	t.Parallel()
	want, err := MarshalReport(RunAll())
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile("../../benchmarks/baseline.json")
	if err != nil {
		t.Fatalf("read tracked baseline: %v", err)
	}
	if string(got) != string(want) {
		t.Fatalf("benchmarks/baseline.json is stale; regenerate with `kestrel bench run -bench-out benchmarks/baseline.json`")
	}
}

func TestCasesAreLabelledAndUnique(t *testing.T) {
	t.Parallel()
	seen := map[string]bool{}
	for _, c := range Corpora() {
		if c.Name == "" || c.Version == "" || c.Description == "" || c.Stage == nil {
			t.Errorf("corpus %q is missing metadata", c.Name)
		}
		for _, cs := range c.Cases {
			if cs.ID == "" {
				t.Errorf("corpus %s has an unlabeled case", c.Name)
			}
			if seen[cs.ID] {
				t.Errorf("duplicate case id %q", cs.ID)
			}
			seen[cs.ID] = true
			if cs.Note == "" {
				t.Errorf("case %s has no note explaining what it pins", cs.ID)
			}
			if strings.TrimSpace(cs.Input) == "" {
				t.Errorf("case %s has no input", cs.ID)
			}
			if cs.Corpus != c.Name {
				t.Errorf("case %s names corpus %q, want %q", cs.ID, cs.Corpus, c.Name)
			}
		}
	}
}

func TestScorerCountsConfusion(t *testing.T) {
	t.Parallel()
	c := Corpus{
		Name: "synthetic", Version: "1", Description: "test",
		Cases: []Case{{
			ID: "s1", Corpus: "synthetic", Input: "x",
			Want: []Unit{"a", "b", "c"},
		}},
		Stage: func(Case) ([]Unit, error) {
			return []Unit{"a", "b", "d", "d"}, nil // duplicate prediction collapses
		},
	}
	res := Run(c)
	cr := res.Results[0]
	if cr.Metrics.TP != 2 || cr.Metrics.FP != 1 || cr.Metrics.FN != 1 {
		t.Fatalf("confusion = %+v (missing=%v spurious=%v)", cr.Metrics, cr.Missing, cr.Spurious)
	}
	if !reflect.DeepEqual(cr.Missing, []Unit{"c"}) {
		t.Errorf("missing = %v", cr.Missing)
	}
	if !reflect.DeepEqual(cr.Spurious, []Unit{"d"}) {
		t.Errorf("spurious = %v", cr.Spurious)
	}
	if want := 2.0 / 3.0; cr.Metrics.Precision < want-0.001 || cr.Metrics.Precision > want+0.001 {
		t.Errorf("precision = %v, want ~%v", cr.Metrics.Precision, want)
	}
}

func TestScorerScoresStageErrorAsMissed(t *testing.T) {
	t.Parallel()
	c := Corpus{
		Name: "synthetic", Version: "1", Description: "test",
		Cases: []Case{{ID: "s1", Corpus: "synthetic", Input: "x", Want: []Unit{"a", "b"}}},
		Stage: func(Case) ([]Unit, error) { return nil, errors.New("boom") },
	}
	res := Run(c)
	cr := res.Results[0]
	if cr.Error != "boom" {
		t.Fatalf("error = %q", cr.Error)
	}
	if cr.Metrics.FN != 2 || cr.Metrics.Recall != 0 {
		t.Fatalf("a failed stage must be scored as recall 0, got %+v", cr.Metrics)
	}
}

func TestEmptyCaseScoresPerfectByConvention(t *testing.T) {
	t.Parallel()
	m := newMetrics(0, 0, 0)
	if m.Precision != 1 || m.Recall != 1 || m.F1 != 1 {
		t.Fatalf("empty case = %+v; want 1/1/1", m)
	}
}

func TestCompareDetectsRegression(t *testing.T) {
	t.Parallel()
	base := &Report{Schema: Schema, Corpora: []CorpusResult{
		{Corpus: "import", Version: "1", Metrics: Metrics{TP: 8, Precision: 1, Recall: 1, F1: 1}},
		{Corpus: "dedupe", Version: "1", Metrics: Metrics{TP: 3, Precision: 1, Recall: 1, F1: 1}},
	}}
	cur := &Report{Schema: Schema, Corpora: []CorpusResult{
		{Corpus: "import", Version: "1", Metrics: Metrics{TP: 7, FP: 1, FN: 1, Precision: 0.875, Recall: 0.875, F1: 0.875}},
		{Corpus: "dedupe", Version: "1", Metrics: Metrics{TP: 2, FP: 1, Precision: 0.6667, Recall: 1, F1: 0.8}},
	}}
	cmp := Compare(base, cur, 0)
	if !cmp.Regressed() {
		t.Fatal("expected regressions")
	}
	// import: precision, recall, f1 all fell. dedupe: precision and f1 fell; recall held.
	if len(cmp.Regressions) != 5 {
		t.Fatalf("regressions = %d, want 5: %+v", len(cmp.Regressions), cmp.Regressions)
	}
	for _, r := range cmp.Regressions {
		if r.Corpus == "dedupe" && r.Metric == "recall" {
			t.Fatalf("recall held at 1.0 and must not be reported: %+v", r)
		}
	}
}

func TestCompareToleranceAndCorpusSetChanges(t *testing.T) {
	t.Parallel()
	base := &Report{Schema: Schema, Corpora: []CorpusResult{
		{Corpus: "import", Metrics: Metrics{Precision: 1, Recall: 1, F1: 1}},
	}}
	cur := &Report{Schema: Schema, Corpora: []CorpusResult{
		{Corpus: "import", Metrics: Metrics{Precision: 0.999, Recall: 1, F1: 0.9995}},
		{Corpus: "newcorpus", Metrics: Metrics{Precision: 1, Recall: 1, F1: 1}},
	}}
	cmp := Compare(base, cur, 0.01) // a 0.001 wobble is inside tolerance
	if cmp.Regressed() {
		t.Fatalf("tolerance should absorb a 0.001 drop: %+v", cmp.Regressions)
	}
	if len(cmp.Added) != 1 || cmp.Added[0] != "newcorpus" {
		t.Fatalf("added = %v", cmp.Added)
	}
	if len(cmp.Removed) != 0 {
		t.Fatalf("removed = %v; nothing was dropped", cmp.Removed)
	}

	// A corpus the baseline tracked but the run no longer produces is a full
	// regression on all three metrics — a dropped corpus silently stops
	// tracking unless it is called out.
	withDedupe := &Report{Schema: Schema, Corpora: []CorpusResult{
		{Corpus: "import", Metrics: Metrics{Precision: 1, Recall: 1, F1: 1}},
		{Corpus: "dedupe", Metrics: Metrics{Precision: 1, Recall: 1, F1: 1}},
	}}
	dropped := Compare(withDedupe, base, 0)
	if len(dropped.Removed) != 1 || dropped.Removed[0] != "dedupe" {
		t.Fatalf("removed = %v", dropped.Removed)
	}
	if len(dropped.Regressions) != 3 {
		t.Fatalf("a dropped corpus must regress all three metrics, got %+v", dropped.Regressions)
	}
}

func TestRunNamed(t *testing.T) {
	t.Parallel()
	rep, err := RunNamed([]string{"dedupe"})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Corpora) != 1 || rep.Corpora[0].Corpus != "dedupe" {
		t.Fatalf("named run = %+v", rep.Corpora)
	}
	if _, err := RunNamed([]string{"nope"}); err == nil {
		t.Fatal("an unknown corpus must be an error")
	}
	all, err := RunNamed(nil)
	if err != nil || len(all.Corpora) != 2 {
		t.Fatalf("an empty selection must run everything: %v %d", err, len(all.Corpora))
	}
}

func TestReportRoundTrip(t *testing.T) {
	t.Parallel()
	rep := RunAll()
	data, err := MarshalReport(rep)
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseReport(data)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(rep, back) {
		t.Fatalf("round trip changed the report")
	}
	if _, err := ParseReport([]byte(`{"schema":"other"}`)); err == nil {
		t.Fatal("a foreign schema must be refused")
	}
}

func TestReportIsDeterministic(t *testing.T) {
	t.Parallel()
	a, _ := MarshalReport(RunAll())
	b, _ := MarshalReport(RunAll())
	if !bytes.Equal(a, b) {
		t.Fatal("two runs differ; the benchmark is not deterministic")
	}
}

func TestTextReportStatesWhatItDoesNotMeasure(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	WriteText(&buf, RunAll())
	out := buf.String()
	if !strings.Contains(out, "NOT vulnerability-detection capability") {
		t.Fatalf("the report must state that it is not a detection benchmark:\n%s", out)
	}
	if !strings.Contains(out, "overall") {
		t.Fatalf("the report must show an overall row:\n%s", out)
	}
}

func TestImportStageRejectsUnknownFormat(t *testing.T) {
	t.Parallel()
	c := importCorpus()
	if _, err := c.Stage(Case{ID: "x", Format: "wireshark", Input: "<x/>"}); err == nil {
		t.Fatal("an unknown scanner dialect must be an error")
	}
}

func TestFindingKeyFold(t *testing.T) {
	t.Parallel()
	if got := findingKey("  SQL  Injection ", "HTTPS://A/"); got != "sql injection|https://a/" {
		t.Fatalf("findingKey = %q", got)
	}
	if pairKey("b", "a") != pairKey("a", "b") {
		t.Fatal("pairKey must be order-independent")
	}
}
