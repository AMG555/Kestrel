package synthbench

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"kestrel/internal/discovery"
)

func TestRunSmallFixturePassesAllChecks(t *testing.T) {
	rep, err := Run(context.Background(), Options{Targets: 3, BatchSize: 2})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if !rep.Passed {
		t.Fatalf("report failed checks: %+v\nmissing nodes=%v spurious nodes=%v missing edges=%v spurious edges=%v",
			rep.FailedChecks(), rep.Quality.MissingNodes, rep.Quality.SpuriousNodes,
			rep.Quality.MissingEdges, rep.Quality.SpuriousEdges)
	}
	if rep.Schema != Schema || rep.Options.Targets != 3 || rep.Options.BatchSize != 2 || rep.Options.Batches != 2 {
		t.Fatalf("schema/options = %q %+v", rep.Schema, rep.Options)
	}
	if rep.Quality.TargetsCovered != 3 || rep.Quality.TitleMismatches != 0 {
		t.Fatalf("quality = %+v", rep.Quality)
	}
	if rep.Quality.NodeMetrics.FP != 0 || rep.Quality.NodeMetrics.FN != 0 ||
		rep.Quality.EdgeMetrics.FP != 0 || rep.Quality.EdgeMetrics.FN != 0 {
		t.Fatalf("metrics not exact: nodes=%+v edges=%+v", rep.Quality.NodeMetrics, rep.Quality.EdgeMetrics)
	}
	if rep.Safety.CanaryPeerHits != 0 || rep.Safety.CanaryLocalHits != 0 || rep.Safety.NonGETRequests != 0 {
		t.Fatalf("safety violated: %+v", rep.Safety)
	}
	if rep.Safety.SkippedOutOfScope != 6 || rep.Safety.SkippedUnsafe != 3 {
		t.Fatalf("scope denials: out=%d unsafe=%d, want 6/3", rep.Safety.SkippedOutOfScope, rep.Safety.SkippedUnsafe)
	}
	if rep.Safety.ExpectedHTTPRequests != 2*2+3*7 || rep.Safety.FixtureRequests != rep.Safety.ExpectedHTTPRequests {
		t.Fatalf("request accounting: fixture=%d expected=%d", rep.Safety.FixtureRequests, rep.Safety.ExpectedHTTPRequests)
	}
	if rep.Safety.UnexpectedRequests != 0 || rep.Safety.NotFetchedRequests != 0 || rep.Safety.DuplicateTargetPaths != 0 {
		t.Fatalf("request hygiene: %+v", rep.Safety)
	}
	if !rep.Persistence.Enabled || rep.Persistence.Runs != 2 || rep.Persistence.IntegrityCheck != "ok" ||
		rep.Persistence.DuplicateNodes != 0 || rep.Persistence.DuplicateEdges != 0 ||
		rep.Persistence.Nodes != rep.Persistence.ExpectedNodes || rep.Persistence.Edges != rep.Persistence.ExpectedEdges {
		t.Fatalf("persistence = %+v", rep.Persistence)
	}
	if rep.Persistence.RunPagesFetched != rep.Safety.FixtureRequests || rep.Persistence.RunSkippedOutOfScope != 6 || rep.Persistence.RunSkippedUnsafe != 3 {
		t.Fatalf("persisted run counters = %+v", rep.Persistence)
	}
	if rep.Performance.PagesFetched != rep.Safety.FixtureRequests || rep.Performance.TotalDurationMs < 0 {
		t.Fatalf("performance = %+v", rep.Performance)
	}

	jsonData, err := MarshalJSONReport(rep)
	if err != nil {
		t.Fatalf("marshal json: %v", err)
	}
	var decoded Report
	if err := json.Unmarshal(jsonData, &decoded); err != nil {
		t.Fatalf("decode json: %v", err)
	}
	if !decoded.Passed || decoded.Options.Targets != 3 {
		t.Fatalf("decoded report mismatch: %+v", decoded)
	}

	var text bytes.Buffer
	WriteText(&text, rep)
	for _, want := range []string{"KESTREL LOCAL SYNTHETIC LAB BENCHMARK", "NOT vulnerability detection", "Checks:"} {
		if !strings.Contains(text.String(), want) {
			t.Fatalf("text report missing %q", want)
		}
	}
	md := rep.Markdown()
	for _, want := range []string{"Synthetic local lab benchmark", "Node units P/R/F1", "Checks"} {
		if !strings.Contains(md, want) {
			t.Fatalf("markdown missing %q:\n%s", want, md)
		}
	}
}

func TestRunNormalizesDefaultsAndRejectsInvalidOptions(t *testing.T) {
	if _, err := normalizeOptions(Options{}); err != nil {
		t.Fatalf("default options rejected: %v", err)
	}
	got, err := normalizeOptions(Options{})
	if err != nil {
		t.Fatal(err)
	}
	if got.Targets != DefaultTargets || got.BatchSize != DefaultBatchSize {
		t.Fatalf("defaults = %+v", got)
	}
	cases := []Options{
		{Targets: -1},
		{Targets: MaxTargets + 1},
		{Targets: 1, BatchSize: -1},
		{Targets: 1, BatchSize: MaxBatchSize + 1},
	}
	for _, opts := range cases {
		if _, err := Run(context.Background(), opts); err == nil {
			t.Fatalf("Run(%+v) unexpectedly succeeded", opts)
		}
	}
}

func TestRunHonorsCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Run(ctx, Options{Targets: 1, BatchSize: 1}); err == nil {
		t.Fatal("canceled context should fail")
	}
}

func TestScoreUnitsAndPercentileHelpers(t *testing.T) {
	expected := map[string]struct{}{"a": {}, "b": {}, "c": {}}
	predicted := map[string]struct{}{"a": {}, "b": {}, "x": {}, "y": {}}
	m, missing, spurious := scoreUnits(expected, predicted)
	if m.TP != 2 || m.FN != 1 || m.FP != 2 {
		t.Fatalf("metrics = %+v", m)
	}
	if m.Precision != 0.5 || m.Recall != 0.6667 || m.F1 != 0.5714 {
		t.Fatalf("precision/recall/f1 = %+v", m)
	}
	if len(missing) != 1 || missing[0] != "c" {
		t.Fatalf("missing = %v", missing)
	}
	if len(spurious) != 2 || spurious[0] != "x" || spurious[1] != "y" {
		t.Fatalf("spurious = %v", spurious)
	}
	empty, _, _ := scoreUnits(map[string]struct{}{}, map[string]struct{}{})
	if empty.Precision != 1 || empty.Recall != 1 || empty.F1 != 1 {
		t.Fatalf("empty metrics = %+v", empty)
	}
	if got := percentile(nil, 0.5); got != 0 {
		t.Fatalf("nil percentile = %v", got)
	}
	if got := percentile([]float64{40, 10, 30, 20}, 0.5); got != 20 {
		t.Fatalf("p50 = %v", got)
	}
	if got := percentile([]float64{40, 10, 30, 20}, 0.95); got != 40 {
		t.Fatalf("p95 = %v", got)
	}
}

func TestIsForbiddenNodeDetectsCanariesAndMetadata(t *testing.T) {
	origin := "http://127.0.0.2:1234"
	cases := []struct {
		url  string
		want bool
	}{
		{origin + "/sites/0000/", false},
		{origin + "/sites/0000/?next=127.0.0.1", false},
		{"http://127.0.0.3:1/secret", true},
		{"http://127.0.0.1:1/secret", true},
		{"http://169.254.169.254/latest/meta-data/", true},
		{"http://example.test/", true},
	}
	for _, tc := range cases {
		got := isForbiddenNode(&discovery.Node{URL: tc.url}, origin)
		if got != tc.want {
			t.Fatalf("isForbiddenNode(%q) = %v, want %v", tc.url, got, tc.want)
		}
	}
}

func TestRunReleasesConnectionsAcrossManyBatches(t *testing.T) {
	rep, err := Run(context.Background(), Options{Targets: 12, BatchSize: 1})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if !rep.Passed {
		t.Fatalf("report failed checks: %+v", rep.FailedChecks())
	}
	if rep.Resources.OpenFDsAvailable && (rep.Resources.OpenFDDelta > 8 || rep.Resources.OpenFDDelta < -8) {
		t.Fatalf("open fd delta = %d (before=%d after=%d max=%d), idle crawl connections were not released",
			rep.Resources.OpenFDDelta, rep.Resources.OpenFDsBefore, rep.Resources.OpenFDsAfter, rep.Resources.OpenFDsMax)
	}
	if rep.Resources.GoroutineDelta > 8 || rep.Resources.GoroutineDelta < -8 {
		t.Fatalf("goroutine delta = %d", rep.Resources.GoroutineDelta)
	}
}
