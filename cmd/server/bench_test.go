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
