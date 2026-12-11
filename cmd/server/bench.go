package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"kestrel/internal/bench"
	"kestrel/internal/clierr"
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
}

// runBenchCommand dispatches the `bench` sub-actions. The benchmark is fully
// deterministic and needs no configuration, datastore or network, so — like
// `runs` — it runs before the server loads and is usable from CI.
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
	default:
		return clierr.New(clierr.CodeUsage, fmt.Sprintf("unknown bench action %q (want: list, run, compare)", opts.Action))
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
