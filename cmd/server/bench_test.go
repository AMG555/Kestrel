package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kestrel/internal/bench"
	"kestrel/internal/clierr"
	"kestrel/internal/synthbench"
)

func TestRunBenchListShowsCorpora(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	if err := runBenchCommand(&out, benchCommandOptions{Action: "list"}); err != nil {
		t.Fatalf("list: %v", err)
	}
	got := out.String()
	for _, name := range []string{"import", "dedupe"} {
		if !strings.Contains(got, name) {
			t.Fatalf("list output missing %q:\n%s", name, got)
		}
	}

	out.Reset()
	if err := runBenchCommand(&out, benchCommandOptions{Action: "list", JSON: true}); err != nil {
		t.Fatalf("list json: %v", err)
	}
	var infos []bench.CorpusInfo
	if err := json.Unmarshal(out.Bytes(), &infos); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(infos) != 2 {
		t.Fatalf("json corpora = %d", len(infos))
	}
}

func TestRunBenchRunFormats(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	if err := runBenchCommand(&out, benchCommandOptions{Action: "run"}); err != nil {
		t.Fatalf("run: %v", err)
	}
	if !strings.Contains(out.String(), "KESTREL CAPABILITY BENCHMARK") {
		t.Fatalf("run text missing header:\n%s", out.String())
	}

	out.Reset()
	if err := runBenchCommand(&out, benchCommandOptions{Action: "run", JSON: true}); err != nil {
		t.Fatalf("run json: %v", err)
	}
	var rep bench.Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if rep.Schema != bench.Schema || len(rep.Corpora) != 2 {
		t.Fatalf("json report = %+v", rep)
	}

	out.Reset()
	if err := runBenchCommand(&out, benchCommandOptions{Action: "run", Markdown: true}); err != nil {
		t.Fatalf("run markdown: %v", err)
	}
	if !strings.Contains(out.String(), "| Corpus | Version |") {
		t.Fatalf("markdown missing header:\n%s", out.String())
	}
}

func TestRunBenchRunWritesTrackedReport(t *testing.T) {
	t.Parallel()
	dest := filepath.Join(t.TempDir(), "baseline.json")
	var out bytes.Buffer
	if err := runBenchCommand(&out, benchCommandOptions{Action: "run", Out: dest}); err != nil {
		t.Fatalf("run: %v", err)
	}
	data, err := os.ReadFile(dest)
	if err != nil {
		t.Fatalf("read written report: %v", err)
	}
	rep, err := bench.ParseReport(data)
	if err != nil {
		t.Fatalf("parse written report: %v", err)
	}
	if rep.Overall.Precision != 1 || rep.Overall.Recall != 1 {
		t.Fatalf("written report not perfect: %+v", rep.Overall)
	}
	if !strings.Contains(out.String(), dest) {
		t.Fatalf("run should say where it wrote the report:\n%s", out.String())
	}
}

func TestRunBenchCompareClean(t *testing.T) {
	t.Parallel()
	dest := filepath.Join(t.TempDir(), "baseline.json")
	var out bytes.Buffer
	if err := runBenchCommand(&out, benchCommandOptions{Action: "run", Out: dest}); err != nil {
		t.Fatalf("seed baseline: %v", err)
	}
	out.Reset()
	if err := runBenchCommand(&out, benchCommandOptions{Action: "compare", Baseline: dest}); err != nil {
		t.Fatalf("compare: %v", err)
	}
	if !strings.Contains(out.String(), "no regression") {
		t.Fatalf("compare should report no regression:\n%s", out.String())
	}
}

func TestRunBenchCompareRegressionGates(t *testing.T) {
	t.Parallel()
	dest := filepath.Join(t.TempDir(), "baseline.json")
	var out bytes.Buffer
	if err := runBenchCommand(&out, benchCommandOptions{Action: "run", Out: dest}); err != nil {
		t.Fatalf("seed baseline: %v", err)
	}
	// Running only one corpus against a two-corpus baseline drops a tracked
	// corpus, which must fail closed.
	out.Reset()
	err := runBenchCommand(&out, benchCommandOptions{Action: "compare", Baseline: dest, Corpora: []string{"import"}})
	if err == nil {
		t.Fatal("a dropped corpus must gate")
	}
	if clierr.CodeOf(err) != clierr.CodeBenchmarkRegression {
		t.Fatalf("code = %s, want benchmark_regression", clierr.CodeOf(err))
	}
}

func TestRunBenchErrors(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	if err := runBenchCommand(&out, benchCommandOptions{Action: "frob"}); err == nil || clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("unknown action: want usage, got %v", err)
	}
	out.Reset()
	if err := runBenchCommand(&out, benchCommandOptions{Action: "run", Corpora: []string{"nope"}}); err == nil || clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("unknown corpus: want usage, got %v", err)
	}
	out.Reset()
	if err := runBenchCommand(&out, benchCommandOptions{Action: "compare", Baseline: filepath.Join(t.TempDir(), "absent.json")}); err == nil || clierr.CodeOf(err) != clierr.CodeConfig {
		t.Fatalf("missing baseline: want config, got %v", err)
	}
	out.Reset()
	bad := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(bad, []byte(`{"schema":"nope"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := runBenchCommand(&out, benchCommandOptions{Action: "compare", Baseline: bad}); err == nil || clierr.CodeOf(err) != clierr.CodeConfig {
		t.Fatalf("foreign schema: want config, got %v", err)
	}
}

func TestRunBenchSyntheticSmall(t *testing.T) {
	// The synthetic report measures process-wide resource deltas (open fds and
	// runtime.NumGoroutine); running it alongside sibling parallel tests makes
	// those deltas reflect their goroutines, not the benchmark's. Keep this test
	// sequential so the bounded-resource checks stay deterministic under -race.
	var out bytes.Buffer
	if err := runBenchCommand(&out, benchCommandOptions{Action: "synthetic", Targets: 2, BatchSize: 2}); err != nil {
		t.Fatalf("synthetic text: %v", err)
	}
	if !strings.Contains(out.String(), "KESTREL LOCAL SYNTHETIC LAB BENCHMARK") {
		t.Fatalf("synthetic text missing header:\n%s", out.String())
	}

	out.Reset()
	if err := runBenchCommand(&out, benchCommandOptions{Action: "synthetic", Targets: 2, BatchSize: 2, JSON: true}); err != nil {
		t.Fatalf("synthetic json: %v", err)
	}
	var rep synthbench.Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("decode synthetic report: %v", err)
	}
	if rep.Schema != synthbench.Schema || !rep.Passed || rep.Options.Targets != 2 || rep.Quality.TargetsCovered != 2 {
		t.Fatalf("synthetic report = %+v", rep)
	}

	out.Reset()
	if err := runBenchCommand(&out, benchCommandOptions{Action: "lab", Targets: 2, BatchSize: 2, Markdown: true}); err != nil {
		t.Fatalf("synthetic markdown: %v", err)
	}
	if !strings.Contains(out.String(), "| Synthetic local lab benchmark | Result |") {
		t.Fatalf("synthetic markdown missing header:\n%s", out.String())
	}

	dest := filepath.Join(t.TempDir(), "synthetic.json")
	out.Reset()
	if err := runBenchCommand(&out, benchCommandOptions{Action: "synthetic", Targets: 2, BatchSize: 2, Out: dest}); err != nil {
		t.Fatalf("synthetic out: %v", err)
	}
	data, err := os.ReadFile(dest)
	if err != nil {
		t.Fatalf("read synthetic out: %v", err)
	}
	var written synthbench.Report
	if err := json.Unmarshal(data, &written); err != nil {
		t.Fatalf("decode written report: %v", err)
	}
	if !written.Passed || written.Schema != synthbench.Schema {
		t.Fatalf("written synthetic report = %+v", written)
	}
	if !strings.Contains(out.String(), dest) {
		t.Fatalf("synthetic out should mention path:\n%s", out.String())
	}
}

func TestRunBenchSyntheticRejectsInvalidFlags(t *testing.T) {
	t.Parallel()
	cases := []benchCommandOptions{
		{Action: "synthetic", Targets: -1, BatchSize: 1},
		{Action: "synthetic", Targets: synthbench.MaxTargets + 1, BatchSize: 1},
		{Action: "synthetic", Targets: 1, BatchSize: -1},
		{Action: "synthetic", Targets: 1, BatchSize: synthbench.MaxBatchSize + 1},
	}
	for _, opts := range cases {
		var out bytes.Buffer
		err := runBenchCommand(&out, opts)
		if err == nil || clierr.CodeOf(err) != clierr.CodeUsage {
			t.Fatalf("opts %+v: want usage, got %v", opts, err)
		}
	}
}

func TestRunBenchSyntheticOutWriteFailureIsConfig(t *testing.T) {
	t.Parallel()
	dest := filepath.Join(t.TempDir(), "missing-dir", "synthetic.json")
	var out bytes.Buffer
	err := runBenchCommand(&out, benchCommandOptions{Action: "synthetic", Targets: 1, BatchSize: 1, Out: dest})
	if err == nil || clierr.CodeOf(err) != clierr.CodeConfig {
		t.Fatalf("write failure: want config, got %v", err)
	}
}
