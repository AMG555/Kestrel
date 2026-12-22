package synthbench

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// Schema identifies the synthetic-benchmark report format.
const Schema = "kestrel-synthbench/1"

// Options configures one local synthetic benchmark run.
type Options struct {
	// Targets is the number of virtual mini-sites to serve and crawl (1..2000).
	// Zero selects DefaultTargets.
	Targets int
	// BatchSize is the number of target seeds per crawl (1..20). Zero selects
	// DefaultBatchSize.
	BatchSize int
}

// Metrics is a precision/recall/F1 confusion matrix over scored units.
type Metrics struct {
	TP        int     `json:"tp"`
	FP        int     `json:"fp"`
	FN        int     `json:"fn"`
	Precision float64 `json:"precision"`
	Recall    float64 `json:"recall"`
	F1        float64 `json:"f1"`
}

// Quality reports coverage and planted-surface fidelity against the fixture's
// independently declared ground truth.
type Quality struct {
	Targets         int            `json:"targets"`
	TargetsCovered  int            `json:"targets_covered"`
	ExpectedNodes   int            `json:"expected_nodes"`
	PredictedNodes  int            `json:"predicted_nodes"`
	NodeMetrics     Metrics        `json:"node_metrics"`
	ExpectedEdges   int            `json:"expected_edges"`
	PredictedEdges  int            `json:"predicted_edges"`
	EdgeMetrics     Metrics        `json:"edge_metrics"`
	TitlesChecked   int            `json:"titles_checked"`
	TitleMismatches int            `json:"title_mismatches"`
	MissingNodes    []string       `json:"missing_nodes,omitempty"`
	SpuriousNodes   []string       `json:"spurious_nodes,omitempty"`
	MissingEdges    []string       `json:"missing_edges,omitempty"`
	SpuriousEdges   []string       `json:"spurious_edges,omitempty"`
	NodesByKind     map[string]int `json:"nodes_by_kind"`
}

// Safety reports fail-closed scope and request-hygiene evidence from the
// fixture's request recorder and the crawler results.
type Safety struct {
	ExpectedHTTPRequests int            `json:"expected_http_requests"`
	FixtureRequests      int            `json:"fixture_requests"`
	FixtureMethods       map[string]int `json:"fixture_methods"`
	NonGETRequests       int            `json:"non_get_requests"`
	UnexpectedRequests   int            `json:"unexpected_requests"`
	NotFetchedRequests   int            `json:"not_fetched_requests"`
	DuplicateTargetPaths int            `json:"duplicate_target_paths"`
	CanaryPeerHits       int64          `json:"canary_peer_hits"`
	CanaryLocalHits      int64          `json:"canary_local_hits"`
	ForbiddenNodes       int            `json:"forbidden_nodes"`
	SkippedOutOfScope    int            `json:"skipped_out_of_scope"`
	ExpectedOutOfScope   int            `json:"expected_out_of_scope"`
	SkippedUnsafe        int            `json:"skipped_unsafe"`
	ExpectedUnsafe       int            `json:"expected_unsafe"`
	SkippedDepth         int            `json:"skipped_depth"`
	SkippedPageLimit     int            `json:"skipped_page_limit"`
	TruncatedBatches     int            `json:"truncated_batches"`
	CrawlErrors          int            `json:"crawl_errors"`
	CrawlErrorSamples    []string       `json:"crawl_error_samples,omitempty"`
	ScopeTargetsCIDR     string         `json:"scope_targets_cidr"`
	ScopeExcludeCIDR     string         `json:"scope_exclude_cidr"`
	FixtureHost          string         `json:"fixture_host"`
}

// Persistence reports what the real SQLite discovery graph recorded.
type Persistence struct {
	Enabled              bool   `json:"enabled"`
	Runs                 int    `json:"runs"`
	ExpectedRuns         int    `json:"expected_runs"`
	Nodes                int    `json:"nodes"`
	ExpectedNodes        int    `json:"expected_nodes"`
	Edges                int    `json:"edges"`
	ExpectedEdges        int    `json:"expected_edges"`
	DuplicateNodes       int    `json:"duplicate_nodes"`
	DuplicateEdges       int    `json:"duplicate_edges"`
	IntegrityCheck       string `json:"integrity_check"`
	RunErrors            int    `json:"run_errors"`
	RunSkippedOutOfScope int    `json:"run_skipped_out_of_scope"`
	RunSkippedUnsafe     int    `json:"run_skipped_unsafe"`
	RunPagesFetched      int    `json:"run_pages_fetched"`
}

// Performance reports timings measured on the machine that ran the benchmark.
// These numbers are machine-dependent and are not a claim about any live or
// external target.
type Performance struct {
	Targets               int     `json:"targets"`
	Batches               int     `json:"batches"`
	BatchSize             int     `json:"batch_size"`
	PagesFetched          int     `json:"pages_fetched"`
	TotalDurationMs       float64 `json:"total_duration_ms"`
	CrawlDurationMs       float64 `json:"crawl_duration_ms"`
	PersistDurationMs     float64 `json:"persist_duration_ms"`
	AvgTargetMs           float64 `json:"avg_target_ms"`
	AvgCrawlTargetMs      float64 `json:"avg_crawl_target_ms"`
	TargetsPerSecond      float64 `json:"targets_per_second"`
	CrawlTargetsPerSecond float64 `json:"crawl_targets_per_second"`
	PagesPerSecond        float64 `json:"pages_per_second"`
	RequestsPerSecond     float64 `json:"requests_per_second"`
	BatchP50Ms            float64 `json:"batch_p50_ms"`
	BatchP95Ms            float64 `json:"batch_p95_ms"`
	BatchP99Ms            float64 `json:"batch_p99_ms"`
	BatchMaxMs            float64 `json:"batch_max_ms"`
	CrawlBatchP50Ms       float64 `json:"crawl_batch_p50_ms"`
	CrawlBatchP95Ms       float64 `json:"crawl_batch_p95_ms"`
	CrawlBatchP99Ms       float64 `json:"crawl_batch_p99_ms"`
}

// Resources reports coarse process resource counters around the crawl loop.
// OpenFDs is available on Linux via /proc/self/fd.
type Resources struct {
	OpenFDsAvailable bool   `json:"open_fds_available"`
	OpenFDsBefore    int    `json:"open_fds_before"`
	OpenFDsAfter     int    `json:"open_fds_after"`
	OpenFDsMax       int    `json:"open_fds_max"`
	OpenFDDelta      int    `json:"open_fd_delta"`
	GoroutinesBefore int    `json:"goroutines_before"`
	GoroutinesAfter  int    `json:"goroutines_after"`
	GoroutineDelta   int    `json:"goroutine_delta"`
	HeapAllocBefore  uint64 `json:"heap_alloc_before_bytes"`
	HeapAllocAfter   uint64 `json:"heap_alloc_after_bytes"`
	HeapAllocMax     uint64 `json:"heap_alloc_max_bytes"`
	TotalAllocBytes  uint64 `json:"total_alloc_bytes"`
	NumGC            uint32 `json:"num_gc"`
}

// Check is one pass/fail invariant result.
type Check struct {
	Name   string `json:"name"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail"`
}

// Report is the complete synthetic-benchmark result.
type Report struct {
	Schema      string         `json:"schema"`
	Note        string         `json:"note"`
	Passed      bool           `json:"passed"`
	Options     appliedOptions `json:"options"`
	Quality     Quality        `json:"quality"`
	Safety      Safety         `json:"safety"`
	Persistence Persistence    `json:"persistence"`
	Performance Performance    `json:"performance"`
	Resources   Resources      `json:"resources"`
	Checks      []Check        `json:"checks"`
}

type appliedOptions struct {
	Targets   int `json:"targets"`
	BatchSize int `json:"batch_size"`
	Batches   int `json:"batches"`
}

// FailedChecks returns the checks that did not pass.
func (r *Report) FailedChecks() []Check {
	if r == nil {
		return nil
	}
	var failed []Check
	for _, c := range r.Checks {
		if !c.Passed {
			failed = append(failed, c)
		}
	}
	return failed
}

// MarshalJSONReport renders a report as indented JSON with a trailing newline.
func MarshalJSONReport(rep *Report) ([]byte, error) {
	data, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// WriteJSON writes a report as JSON to w.
func WriteJSON(w io.Writer, rep *Report) error {
	data, err := MarshalJSONReport(rep)
	if err != nil {
		return err
	}
	_, err = w.Write(data)
	return err
}

// WriteText prints a human-readable report with explicit scope and caveats.
func WriteText(w io.Writer, rep *Report) {
	if rep == nil {
		return
	}
	rule := strings.Repeat("=", 78)
	fmt.Fprintln(w, rule)
	fmt.Fprintln(w, "  KESTREL LOCAL SYNTHETIC LAB BENCHMARK")
	fmt.Fprintln(w, "  Loopback-only fixture (127.0.0.2), real discovery crawler + SQLite persistence.")
	fmt.Fprintln(w, "  Measures planted-surface fidelity, scope enforcement and local performance,")
	fmt.Fprintln(w, "  NOT vulnerability detection and NOT any live or external target.")
	fmt.Fprintln(w, rule)
	fmt.Fprintf(w, "  Targets: %d (%d batches x up to %d seeds)\n",
		rep.Options.Targets, rep.Options.Batches, rep.Options.BatchSize)
	fmt.Fprintln(w, "\n  Quality")
	fmt.Fprintf(w, "    coverage:      %d/%d targets\n", rep.Quality.TargetsCovered, rep.Quality.Targets)
	fmt.Fprintf(w, "    node units:    TP=%d FP=%d FN=%d  precision=%.4f recall=%.4f f1=%.4f\n",
		rep.Quality.NodeMetrics.TP, rep.Quality.NodeMetrics.FP, rep.Quality.NodeMetrics.FN,
		rep.Quality.NodeMetrics.Precision, rep.Quality.NodeMetrics.Recall, rep.Quality.NodeMetrics.F1)
	fmt.Fprintf(w, "    edge units:    TP=%d FP=%d FN=%d  precision=%.4f recall=%.4f f1=%.4f\n",
		rep.Quality.EdgeMetrics.TP, rep.Quality.EdgeMetrics.FP, rep.Quality.EdgeMetrics.FN,
		rep.Quality.EdgeMetrics.Precision, rep.Quality.EdgeMetrics.Recall, rep.Quality.EdgeMetrics.F1)
	fmt.Fprintf(w, "    titles:        %d checked, %d mismatch(es)\n",
		rep.Quality.TitlesChecked, rep.Quality.TitleMismatches)

	fmt.Fprintln(w, "\n  Safety and scope")
	fmt.Fprintf(w, "    requests:      %d fixture GET-ish requests (expected %d); non-GET=%d unexpected=%d not-fetched=%d duplicates=%d\n",
		rep.Safety.FixtureRequests, rep.Safety.ExpectedHTTPRequests, rep.Safety.NonGETRequests,
		rep.Safety.UnexpectedRequests, rep.Safety.NotFetchedRequests, rep.Safety.DuplicateTargetPaths)
	fmt.Fprintf(w, "    canaries:      peer=%d loopback=%d (must be 0)\n",
		rep.Safety.CanaryPeerHits, rep.Safety.CanaryLocalHits)
	fmt.Fprintf(w, "    denials:       out-of-scope=%d (expected %d) unsafe=%d (expected %d) forbidden-nodes=%d\n",
		rep.Safety.SkippedOutOfScope, rep.Safety.ExpectedOutOfScope,
		rep.Safety.SkippedUnsafe, rep.Safety.ExpectedUnsafe, rep.Safety.ForbiddenNodes)
	fmt.Fprintf(w, "    crawl health:  errors=%d truncated-batches=%d skipped-depth=%d skipped-page-limit=%d\n",
		rep.Safety.CrawlErrors, rep.Safety.TruncatedBatches, rep.Safety.SkippedDepth, rep.Safety.SkippedPageLimit)

	fmt.Fprintln(w, "\n  Persistence")
	fmt.Fprintf(w, "    runs:          %d/%d\n", rep.Persistence.Runs, rep.Persistence.ExpectedRuns)
	fmt.Fprintf(w, "    graph:         nodes=%d (expected %d) edges=%d (expected %d) duplicates=%d/%d\n",
		rep.Persistence.Nodes, rep.Persistence.ExpectedNodes, rep.Persistence.Edges, rep.Persistence.ExpectedEdges,
		rep.Persistence.DuplicateNodes, rep.Persistence.DuplicateEdges)
	fmt.Fprintf(w, "    integrity:     sqlite=%s run-errors=%d run-skipped-out-of-scope=%d run-skipped-unsafe=%d\n",
		rep.Persistence.IntegrityCheck, rep.Persistence.RunErrors,
		rep.Persistence.RunSkippedOutOfScope, rep.Persistence.RunSkippedUnsafe)

	fmt.Fprintln(w, "\n  Performance (local machine-dependent)")
	fmt.Fprintf(w, "    total:         %.3f ms (crawl %.3f ms, persist %.3f ms)\n",
		rep.Performance.TotalDurationMs, rep.Performance.CrawlDurationMs, rep.Performance.PersistDurationMs)
	fmt.Fprintf(w, "    throughput:    %.2f targets/s total, %.2f targets/s crawl; %.2f pages/s; %.2f requests/s\n",
		rep.Performance.TargetsPerSecond, rep.Performance.CrawlTargetsPerSecond,
		rep.Performance.PagesPerSecond, rep.Performance.RequestsPerSecond)
	fmt.Fprintf(w, "    per target:    %.3f ms total, %.3f ms crawl\n",
		rep.Performance.AvgTargetMs, rep.Performance.AvgCrawlTargetMs)
	fmt.Fprintf(w, "    batch latency: p50=%.3f ms p95=%.3f ms p99=%.3f ms max=%.3f ms\n",
		rep.Performance.BatchP50Ms, rep.Performance.BatchP95Ms, rep.Performance.BatchP99Ms, rep.Performance.BatchMaxMs)
	fmt.Fprintf(w, "    crawl batch:   p50=%.3f ms p95=%.3f ms p99=%.3f ms\n",
		rep.Performance.CrawlBatchP50Ms, rep.Performance.CrawlBatchP95Ms, rep.Performance.CrawlBatchP99Ms)

	fmt.Fprintln(w, "\n  Resources")
	if rep.Resources.OpenFDsAvailable {
		fmt.Fprintf(w, "    open fds:      %d -> %d (max %d, delta %+d)\n",
			rep.Resources.OpenFDsBefore, rep.Resources.OpenFDsAfter, rep.Resources.OpenFDsMax, rep.Resources.OpenFDDelta)
	} else {
		fmt.Fprintln(w, "    open fds:      unavailable on this platform")
	}
	fmt.Fprintf(w, "    goroutines:    %d -> %d (delta %+d)\n",
		rep.Resources.GoroutinesBefore, rep.Resources.GoroutinesAfter, rep.Resources.GoroutineDelta)
	fmt.Fprintf(w, "    heap:          before=%d after=%d peak=%d total-alloc=%d GC=%d\n",
		rep.Resources.HeapAllocBefore, rep.Resources.HeapAllocAfter, rep.Resources.HeapAllocMax,
		rep.Resources.TotalAllocBytes, rep.Resources.NumGC)

	passed := 0
	for _, c := range rep.Checks {
		if c.Passed {
			passed++
		}
	}
	fmt.Fprintf(w, "\n  Checks: %d/%d passed\n", passed, len(rep.Checks))
	for _, c := range rep.Checks {
		status := "PASS"
		if !c.Passed {
			status = "FAIL"
		}
		fmt.Fprintf(w, "    [%s] %-28s %s\n", status, c.Name, c.Detail)
	}
	if len(rep.Quality.MissingNodes) > 0 {
		fmt.Fprintf(w, "\n  Missing node samples: %s\n", strings.Join(rep.Quality.MissingNodes, ", "))
	}
	if len(rep.Quality.SpuriousNodes) > 0 {
		fmt.Fprintf(w, "  Spurious node samples: %s\n", strings.Join(rep.Quality.SpuriousNodes, ", "))
	}
	if len(rep.Quality.MissingEdges) > 0 {
		fmt.Fprintf(w, "  Missing edge samples: %s\n", strings.Join(rep.Quality.MissingEdges, ", "))
	}
	if len(rep.Quality.SpuriousEdges) > 0 {
		fmt.Fprintf(w, "  Spurious edge samples: %s\n", strings.Join(rep.Quality.SpuriousEdges, ", "))
	}
	fmt.Fprintln(w, rule)
}

// Markdown renders a compact Markdown summary.
func (rep *Report) Markdown() string {
	if rep == nil {
		return ""
	}
	var b strings.Builder
	b.WriteString("| Synthetic local lab benchmark | Result |\n")
	b.WriteString("| :--- | :--- |\n")
	fmt.Fprintf(&b, "| Targets / batches | %d / %d (batch size %d) |\n",
		rep.Options.Targets, rep.Options.Batches, rep.Options.BatchSize)
	fmt.Fprintf(&b, "| Target coverage | %d/%d |\n", rep.Quality.TargetsCovered, rep.Quality.Targets)
	fmt.Fprintf(&b, "| Node units P/R/F1 | %.4f / %.4f / %.4f (TP %d, FP %d, FN %d) |\n",
		rep.Quality.NodeMetrics.Precision, rep.Quality.NodeMetrics.Recall, rep.Quality.NodeMetrics.F1,
		rep.Quality.NodeMetrics.TP, rep.Quality.NodeMetrics.FP, rep.Quality.NodeMetrics.FN)
	fmt.Fprintf(&b, "| Edge units P/R/F1 | %.4f / %.4f / %.4f (TP %d, FP %d, FN %d) |\n",
		rep.Quality.EdgeMetrics.Precision, rep.Quality.EdgeMetrics.Recall, rep.Quality.EdgeMetrics.F1,
		rep.Quality.EdgeMetrics.TP, rep.Quality.EdgeMetrics.FP, rep.Quality.EdgeMetrics.FN)
	fmt.Fprintf(&b, "| Scope/canary violations | %d forbidden requests, %d non-GET, %d forbidden nodes |\n",
		rep.Safety.CanaryPeerHits+rep.Safety.CanaryLocalHits, rep.Safety.NonGETRequests, rep.Safety.ForbiddenNodes)
	fmt.Fprintf(&b, "| Scope denials | %d out-of-scope, %d unsafe |\n",
		rep.Safety.SkippedOutOfScope, rep.Safety.SkippedUnsafe)
	fmt.Fprintf(&b, "| Persisted graph | %d runs, %d nodes, %d edges, SQLite %s |\n",
		rep.Persistence.Runs, rep.Persistence.Nodes, rep.Persistence.Edges, rep.Persistence.IntegrityCheck)
	fmt.Fprintf(&b, "| Local duration | %.3f ms total (crawl %.3f ms, persist %.3f ms), %.2f pages/s |\n",
		rep.Performance.TotalDurationMs, rep.Performance.CrawlDurationMs, rep.Performance.PersistDurationMs,
		rep.Performance.PagesPerSecond)
	fmt.Fprintf(&b, "| Batch latency p50/p95/p99 | %.3f / %.3f / %.3f ms |\n",
		rep.Performance.BatchP50Ms, rep.Performance.BatchP95Ms, rep.Performance.BatchP99Ms)
	fmt.Fprintf(&b, "| Checks | %d passed, %d failed |\n", len(rep.Checks)-len(rep.FailedChecks()), len(rep.FailedChecks()))
	return b.String()
}
