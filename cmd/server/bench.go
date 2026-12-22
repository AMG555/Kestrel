package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"kestrel/internal/bench"
	"kestrel/internal/clierr"
	"kestrel/internal/synthbench"
)

// defaultBenchBaseline is the tracked baseline shipped in the repository, so
// `kestrel bench compare` works with no arguments.
const defaultBenchBaseline = "benchmarks/baseline.json"

// benchCommandOptions carries the parsed `kestrel bench` invocation.
type benchCommandOptions struct {
	Action    string
	Corpora   []string
	Baseline  string
	Tolerance float64
	JSON      bool
	Markdown  bool
	Out       string
	// Targets and BatchSize configure `bench synthetic` (local loopback-only
	// fixture); zero selects the synthetic benchmark defaults.
	Targets   int
	BatchSize int
}

// runBenchCommand dispatches the `bench` sub-actions. The deterministic corpus
// needs no configuration, datastore or network; `synthetic` starts only a
// loopback fixture and an ephemeral SQLite file. Both run before the server
// loads and are usable from CI.
func runBenchCommand(out io.Writer, opts benchCommandOptions) error {
	action := strings.ToLower(strings.TrimSpace(opts.Action))
	if action == "" {
		action = "run"
	}
	switch action {
	case "list", "ls":
		return runBenchList(out, opts.JSON)
	case "run", "report":
		return runBenchRun(out, opts)
	case "compare", "gate":
		return runBenchCompare(out, opts)
	case "synthetic", "synth", "lab":
		return runBenchSynthetic(out, opts)
	default:
		return clierr.New(clierr.CodeUsage, fmt.Sprintf("unknown bench action %q (want: list, run, compare, synthetic)", opts.Action))
	}
}

func runBenchList(out io.Writer, asJSON bool) error {
	corpora := bench.CorporaInfo()
	if asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(corpora)
	}
	fmt.Fprintf(out, "Benchmark corpora (%d), each deterministic with known ground truth:\n", len(corpora))
	for _, c := range corpora {
		fmt.Fprintf(out, "  %-8s v%-3s %d case(s)  unit: %s\n", c.Name, c.Version, c.Cases, c.Units)
		fmt.Fprintf(out, "    %s\n", c.Description)
	}
	return nil
}

func runBenchRun(out io.Writer, opts benchCommandOptions) error {
	rep, err := bench.RunNamed(opts.Corpora)
	if err != nil {
		return clierr.Wrap(clierr.CodeUsage, err)
	}

	if dest := strings.TrimSpace(opts.Out); dest != "" {
		data, merr := bench.MarshalReport(rep)
		if merr != nil {
			return clierr.Wrap(clierr.CodeRuntime, merr)
		}
		if werr := os.WriteFile(dest, data, 0o644); werr != nil {
			return clierr.Wrap(clierr.CodeConfig, fmt.Errorf("write benchmark report: %w", werr))
		}
	}

	switch {
	case opts.JSON:
		if err := bench.WriteJSON(out, rep); err != nil {
			return clierr.Wrap(clierr.CodeRuntime, err)
		}
	case opts.Markdown:
		fmt.Fprint(out, rep.MarkdownTable())
	default:
		bench.WriteText(out, rep)
	}

	if dest := strings.TrimSpace(opts.Out); dest != "" {
		fmt.Fprintf(out, "Wrote tracked benchmark report to %s.\n", dest)
	}
	return nil
}

func runBenchCompare(out io.Writer, opts benchCommandOptions) error {
	rep, err := bench.RunNamed(opts.Corpora)
	if err != nil {
		return clierr.Wrap(clierr.CodeUsage, err)
	}
	base, err := loadBenchBaseline(opts.Baseline)
	if err != nil {
		return err
	}
	cmp := bench.Compare(base, &rep, opts.Tolerance)

	if opts.JSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		payload := map[string]any{
			"baseline":    benchBaselinePathLabel(opts.Baseline),
			"baselineRun": base.Overall,
			"currentRun":  rep.Overall,
			"comparison":  cmp,
		}
		if werr := enc.Encode(payload); werr != nil {
			return clierr.Wrap(clierr.CodeRuntime, werr)
		}
	} else {
		fmt.Fprintf(out, "Benchmark baseline: %s\n", benchBaselinePathLabel(opts.Baseline))
		fmt.Fprintf(out, "  baseline overall: precision %.4f recall %.4f f1 %.4f\n",
			base.Overall.Precision, base.Overall.Recall, base.Overall.F1)
		fmt.Fprintf(out, "  current  overall: precision %.4f recall %.4f f1 %.4f\n",
			rep.Overall.Precision, rep.Overall.Recall, rep.Overall.F1)
		for _, name := range cmp.Added {
			fmt.Fprintf(out, "  new corpus (no baseline): %s\n", name)
		}
		for _, name := range cmp.Removed {
			fmt.Fprintf(out, "  dropped corpus: %s\n", name)
		}
		if cmp.Regressed() {
			fmt.Fprintf(out, "  %d regression(s):\n", len(cmp.Regressions))
			for _, r := range cmp.Regressions {
				fmt.Fprintf(out, "    %s\n", r)
			}
		} else {
			fmt.Fprintln(out, "  no regression: every tracked metric is at or above its baseline.")
		}
	}

	if cmp.Regressed() {
		return clierr.New(clierr.CodeBenchmarkRegression,
			fmt.Sprintf("%d benchmark metric(s) fell below the baseline", len(cmp.Regressions)))
	}
	return nil
}

func runBenchSynthetic(out io.Writer, opts benchCommandOptions) error {
	if opts.Targets < 0 || opts.Targets > synthbench.MaxTargets {
		return clierr.New(clierr.CodeUsage, fmt.Sprintf("bench synthetic targets must be between 1 and %d, got %d", synthbench.MaxTargets, opts.Targets))
	}
	if opts.BatchSize < 0 || opts.BatchSize > synthbench.MaxBatchSize {
		return clierr.New(clierr.CodeUsage, fmt.Sprintf("bench synthetic batch size must be between 1 and %d, got %d", synthbench.MaxBatchSize, opts.BatchSize))
	}
	rep, err := synthbench.Run(context.Background(), synthbench.Options{
		Targets:   opts.Targets,
		BatchSize: opts.BatchSize,
	})
	if err != nil {
		return clierr.Wrap(clierr.CodeRuntime, err)
	}

	if dest := strings.TrimSpace(opts.Out); dest != "" {
		data, merr := synthbench.MarshalJSONReport(rep)
		if merr != nil {
			return clierr.Wrap(clierr.CodeRuntime, merr)
		}
		if werr := os.WriteFile(dest, data, 0o644); werr != nil {
			return clierr.Wrap(clierr.CodeConfig, fmt.Errorf("write synthetic benchmark report: %w", werr))
		}
	}

	switch {
	case opts.JSON:
		if err := synthbench.WriteJSON(out, rep); err != nil {
			return clierr.Wrap(clierr.CodeRuntime, err)
		}
	case opts.Markdown:
		fmt.Fprint(out, rep.Markdown())
	default:
		synthbench.WriteText(out, rep)
	}

	if dest := strings.TrimSpace(opts.Out); dest != "" {
		fmt.Fprintf(out, "Wrote synthetic benchmark report to %s.\n", dest)
	}
	if failed := rep.FailedChecks(); len(failed) > 0 {
		names := make([]string, 0, len(failed))
		for _, c := range failed {
			names = append(names, c.Name)
		}
		return clierr.New(clierr.CodeBenchmarkRegression,
			fmt.Sprintf("synthetic benchmark failed %d check(s): %s", len(failed), strings.Join(names, ", ")))
	}
	return nil
}

func loadBenchBaseline(path string) (*bench.Report, error) {
	p := strings.TrimSpace(path)
	if p == "" {
		p = defaultBenchBaseline
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return nil, clierr.Wrap(clierr.CodeConfig, fmt.Errorf("read benchmark baseline %s: %w", p, err))
	}
	rep, err := bench.ParseReport(data)
	if err != nil {
		return nil, clierr.Wrap(clierr.CodeConfig, fmt.Errorf("parse benchmark baseline %s: %w", p, err))
	}
	return &rep, nil
}

func benchBaselinePathLabel(path string) string {
	if p := strings.TrimSpace(path); p != "" {
		return p
	}
	return defaultBenchBaseline
}
