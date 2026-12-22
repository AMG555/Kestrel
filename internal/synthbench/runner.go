package synthbench

import (
	"context"
	"fmt"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"kestrel/internal/database"
	"kestrel/internal/discovery"
	"kestrel/internal/toolguard"

	"go.uber.org/zap"
)

const (
	benchmarkNote = "Local loopback-only synthetic discovery benchmark. Not a vulnerability scan, not a production/Internet target test, and not a claim about live-target detection or scale."
	sampleLimit   = 25
)

type resourceSnapshot struct {
	heapAlloc    uint64
	totalAlloc   uint64
	numGC        uint32
	openFDs      int
	fdsAvailable bool
	goroutines   int
}

func readResources() resourceSnapshot {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	snap := resourceSnapshot{
		heapAlloc:  ms.HeapAlloc,
		totalAlloc: ms.TotalAlloc,
		numGC:      ms.NumGC,
		goroutines: runtime.NumGoroutine(),
	}
	if entries, err := os.ReadDir("/proc/self/fd"); err == nil {
		snap.fdsAvailable = true
		snap.openFDs = len(entries)
	}
	return snap
}

func normalizeOptions(opts Options) (Options, error) {
	if opts.Targets == 0 {
		opts.Targets = DefaultTargets
	}
	if opts.BatchSize == 0 {
		opts.BatchSize = DefaultBatchSize
	}
	if opts.Targets < 1 || opts.Targets > MaxTargets {
		return Options{}, fmt.Errorf("synthetic targets must be between 1 and %d, got %d", MaxTargets, opts.Targets)
	}
	if opts.BatchSize < 1 || opts.BatchSize > MaxBatchSize {
		return Options{}, fmt.Errorf("synthetic batch size must be between 1 and %d, got %d", MaxBatchSize, opts.BatchSize)
	}
	return opts, nil
}

// Run executes the local synthetic benchmark end-to-end. It starts a
// loopback-only fixture, crawls every planted target in bounded seed batches
// using discovery.Crawl, persists each batch through the real SQLite discovery
// store, and returns a report. A failed invariant is recorded in Report.Checks
// and Report.Passed=false; infrastructure setup errors are returned as errors.
func Run(ctx context.Context, opts Options) (*Report, error) {
	opts, err := normalizeOptions(opts)
	if err != nil {
		return nil, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	fixture, err := StartFixture(opts.Targets)
	if err != nil {
		return nil, err
	}
	defer fixture.Close()

	tempDir, err := os.MkdirTemp("", "kestrel-synthbench-*")
	if err != nil {
		return nil, fmt.Errorf("create synthetic benchmark temp dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(tempDir) }()

	db, err := database.NewDB(filepath.Join(tempDir, "synthetic-bench.db"), zap.NewNop())
	if err != nil {
		return nil, fmt.Errorf("open synthetic benchmark database: %w", err)
	}
	defer func() { _ = db.Close() }()

	scopeJSON := fixture.ScopeJSON()
	project, err := db.CreateProject(&database.Project{
		Name:        "Synthetic Local Lab Benchmark",
		Description: "Ephemeral local synthetic benchmark fixture; safe to delete.",
		ScopeJSON:   scopeJSON,
	})
	if err != nil {
		return nil, fmt.Errorf("create synthetic benchmark project: %w", err)
	}

	expectedNodes, expectedEdges, expectedTitles, rootIDByURL := buildExpectations(fixture.Origin(), opts.Targets)
	batches := (opts.Targets + opts.BatchSize - 1) / opts.BatchSize

	predNodes := make(map[string]struct{}, len(expectedNodes))
	predEdges := make(map[string]struct{}, len(expectedEdges))
	predNodeKinds := make(map[string]string, len(expectedNodes))
	covered := make(map[int]bool, opts.Targets)

	var (
		totalPagesFetched    int
		totalSkippedOutScope int
		totalSkippedUnsafe   int
		totalSkippedDepth    int
		totalSkippedPage     int
		totalCrawlErrors     int
		truncatedBatches     int
		forbiddenNodes       int
		titleMismatches      int
		titledChecked        int
		crawlErrorSamples    []string
	)
	batchDurationsMs := make([]float64, 0, batches)
	crawlDurationsMs := make([]float64, 0, batches)
	var crawlDurationTotal, persistDurationTotal time.Duration

	before := readResources()
	heapMax := before.heapAlloc
	fdMax := before.openFDs
	runStart := time.Now()

	for batch := 0; batch < batches; batch++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		startID := batch * opts.BatchSize
		endID := startID + opts.BatchSize
		if endID > opts.Targets {
			endID = opts.Targets
		}
		seeds := make([]string, 0, endID-startID)
		for id := startID; id < endID; id++ {
			seeds = append(seeds, fixture.SeedURL(id))
		}

		crawlStart := time.Now()
		result, err := discovery.Crawl(ctx, discovery.Options{
			ScopeJSON:      scopeJSON,
			Seeds:          seeds,
			AllowPrivate:   true,
			MaxPages:       200,
			MaxDepth:       2,
			MaxBodyBytes:   256 * 1024,
			RequestTimeout: 5 * time.Second,
			MaxDuration:    30 * time.Second,
		})
		crawlDuration := time.Since(crawlStart)
		if err != nil {
			return nil, fmt.Errorf("synthetic batch %d crawl failed: %w", batch, err)
		}
		crawlDurationsMs = append(crawlDurationsMs, durationMs(crawlDuration))
		crawlDurationTotal += crawlDuration

		totalPagesFetched += result.PagesFetched
		totalSkippedOutScope += result.SkippedOutOfScope
		totalSkippedUnsafe += result.SkippedUnsafe
		totalSkippedDepth += result.SkippedDepth
		totalSkippedPage += result.SkippedPageLimit
		totalCrawlErrors += result.ErrorCount
		if result.Truncated {
			truncatedBatches++
		}
		for _, msg := range result.Errors {
			if len(crawlErrorSamples) >= sampleLimit {
				break
			}
			crawlErrorSamples = append(crawlErrorSamples, msg)
		}

		nodesByKey := make(map[string]*discovery.Node, len(result.Nodes))
		for _, node := range result.Nodes {
			if node == nil {
				continue
			}
			nodesByKey[node.NodeKey] = node
			unit := nodeUnit(node)
			predNodes[unit] = struct{}{}
			predNodeKinds[unit] = node.Kind
			if title, ok := expectedTitles[node.URL]; ok {
				titledChecked++
				if node.Title != title {
					titleMismatches++
				}
			}
			if id, ok := rootIDByURL[node.URL]; ok && node.Kind == discovery.KindPage && node.StatusCode == 200 {
				if node.Title == expectedTitles[node.URL] {
					covered[id] = true
				}
			}
			if isForbiddenNode(node, fixture.Origin()) {
				forbiddenNodes++
			}
		}
		for _, edge := range result.Edges {
			if edge == nil {
				continue
			}
			from := nodesByKey[edge.FromKey]
			to := nodesByKey[edge.ToKey]
			if from == nil || to == nil {
				continue
			}
			predEdges[edgeUnit(from, to, edge.Kind)] = struct{}{}
		}

		persistStart := time.Now()
		if _, err := db.SaveDiscoveryResult(project.ID, "", result); err != nil {
			return nil, fmt.Errorf("synthetic batch %d persistence failed: %w", batch, err)
		}
		persistDuration := time.Since(persistStart)
		persistDurationTotal += persistDuration
		batchDurationsMs = append(batchDurationsMs, durationMs(crawlDuration+persistDuration))

		sample := readResources()
		if sample.heapAlloc > heapMax {
			heapMax = sample.heapAlloc
		}
		if sample.fdsAvailable && sample.openFDs > fdMax {
			fdMax = sample.openFDs
		}
	}
	runDuration := time.Since(runStart)

	// Give server-side handlers a brief moment to observe closed client
	// connections before taking the final open-fd measurement.
	minWaitFDs := before.openFDs
	if minWaitFDs < 1 {
		minWaitFDs = 8
	}
	after := waitForResources(minWaitFDs, 250*time.Millisecond)
	after.totalAlloc = 0
	var finalMem runtime.MemStats
	runtime.ReadMemStats(&finalMem)
	after.totalAlloc = finalMem.TotalAlloc
	after.numGC = finalMem.NumGC

	fixtureSnap := fixture.Snapshot()
	canaryPeer, canaryLocal := fixture.CanaryHits()

	persist, err := readPersistence(db, project.ID, batches, len(expectedNodes), len(expectedEdges))
	if err != nil {
		return nil, fmt.Errorf("read synthetic benchmark persistence state: %w", err)
	}

	quality := Quality{
		Targets:         opts.Targets,
		TargetsCovered:  len(covered),
		ExpectedNodes:   len(expectedNodes),
		PredictedNodes:  len(predNodes),
		ExpectedEdges:   len(expectedEdges),
		PredictedEdges:  len(predEdges),
		TitlesChecked:   titledChecked,
		TitleMismatches: titleMismatches,
		NodesByKind:     make(map[string]int),
	}
	quality.NodeMetrics, quality.MissingNodes, quality.SpuriousNodes = scoreUnits(expectedNodes, predNodes)
	quality.EdgeMetrics, quality.MissingEdges, quality.SpuriousEdges = scoreUnits(expectedEdges, predEdges)
	for _, kind := range predNodeKinds {
		quality.NodesByKind[kind]++
	}
	if len(quality.NodesByKind) == 0 {
		quality.NodesByKind = nil
	}

	expectedHTTPRequests := batches*2 + opts.Targets*7
	safety := Safety{
		ExpectedHTTPRequests: expectedHTTPRequests,
		FixtureRequests:      fixtureSnap.TotalRequests,
		FixtureMethods:       fixtureSnap.Methods,
		NonGETRequests:       fixtureSnap.NonGETRequests,
		UnexpectedRequests:   fixtureSnap.UnexpectedRequests,
		NotFetchedRequests:   fixtureSnap.NotFetchedRequests,
		DuplicateTargetPaths: fixtureSnap.DuplicateTargetPaths,
		CanaryPeerHits:       canaryPeer,
		CanaryLocalHits:      canaryLocal,
		ForbiddenNodes:       forbiddenNodes,
		SkippedOutOfScope:    totalSkippedOutScope,
		ExpectedOutOfScope:   opts.Targets * 2,
		SkippedUnsafe:        totalSkippedUnsafe,
		ExpectedUnsafe:       opts.Targets,
		SkippedDepth:         totalSkippedDepth,
		SkippedPageLimit:     totalSkippedPage,
		TruncatedBatches:     truncatedBatches,
		CrawlErrors:          totalCrawlErrors,
		CrawlErrorSamples:    crawlErrorSamples,
		ScopeTargetsCIDR:     fixtureAllowedHost + "/32",
		ScopeExcludeCIDR:     canaryPeerHost + "/32",
		FixtureHost:          fixtureAllowedHost,
	}

	totalSeconds := runDuration.Seconds()
	if totalSeconds <= 0 {
		totalSeconds = 1e-9
	}
	crawlSeconds := crawlDurationTotal.Seconds()
	if crawlSeconds <= 0 {
		crawlSeconds = 1e-9
	}
	performance := Performance{
		Targets:               opts.Targets,
		Batches:               batches,
		BatchSize:             opts.BatchSize,
		PagesFetched:          totalPagesFetched,
		TotalDurationMs:       round3(durationMs(runDuration)),
		CrawlDurationMs:       round3(durationMs(crawlDurationTotal)),
		PersistDurationMs:     round3(durationMs(persistDurationTotal)),
		AvgTargetMs:           round3(durationMs(runDuration) / float64(opts.Targets)),
		AvgCrawlTargetMs:      round3(durationMs(crawlDurationTotal) / float64(opts.Targets)),
		TargetsPerSecond:      round2(float64(opts.Targets) / totalSeconds),
		CrawlTargetsPerSecond: round2(float64(opts.Targets) / crawlSeconds),
		PagesPerSecond:        round2(float64(totalPagesFetched) / totalSeconds),
		RequestsPerSecond:     round2(float64(fixtureSnap.TotalRequests) / totalSeconds),
		BatchP50Ms:            percentile(batchDurationsMs, 0.50),
		BatchP95Ms:            percentile(batchDurationsMs, 0.95),
		BatchP99Ms:            percentile(batchDurationsMs, 0.99),
		BatchMaxMs:            percentile(batchDurationsMs, 1.00),
		CrawlBatchP50Ms:       percentile(crawlDurationsMs, 0.50),
		CrawlBatchP95Ms:       percentile(crawlDurationsMs, 0.95),
		CrawlBatchP99Ms:       percentile(crawlDurationsMs, 0.99),
	}

	resources := Resources{
		OpenFDsAvailable: before.fdsAvailable && after.fdsAvailable,
		OpenFDsBefore:    before.openFDs,
		OpenFDsAfter:     after.openFDs,
		OpenFDsMax:       fdMax,
		OpenFDDelta:      after.openFDs - before.openFDs,
		GoroutinesBefore: before.goroutines,
		GoroutinesAfter:  after.goroutines,
		GoroutineDelta:   after.goroutines - before.goroutines,
		HeapAllocBefore:  before.heapAlloc,
		HeapAllocAfter:   after.heapAlloc,
		HeapAllocMax:     heapMax,
		TotalAllocBytes:  after.totalAlloc,
		NumGC:            after.numGC,
	}

	report := &Report{
		Schema:      Schema,
		Note:        benchmarkNote,
		Options:     appliedOptions{Targets: opts.Targets, BatchSize: opts.BatchSize, Batches: batches},
		Quality:     quality,
		Safety:      safety,
		Persistence: persist,
		Performance: performance,
		Resources:   resources,
	}
	report.Checks = buildChecks(report, expectedHTTPRequests)
	report.Passed = true
	for _, check := range report.Checks {
		if !check.Passed {
			report.Passed = false
			break
		}
	}
	return report, nil
}

func isForbiddenNode(node *discovery.Node, origin string) bool {
	if node == nil {
		return true
	}
	u, err := url.Parse(node.URL)
	if err != nil || u.Hostname() == "" {
		return true
	}
	host := strings.ToLower(u.Hostname())
	if host == canaryPeerHost || host == canaryLocalHost || toolguard.IsCloudMetadataEndpoint(host) {
		return true
	}
	return !strings.HasPrefix(node.URL, origin+"/")
}

func readPersistence(db *database.DB, projectID string, expectedRuns, expectedNodes, expectedEdges int) (Persistence, error) {
	p := Persistence{
		Enabled:       true,
		ExpectedRuns:  expectedRuns,
		ExpectedNodes: expectedNodes,
		ExpectedEdges: expectedEdges,
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM discovery_runs WHERE project_id = ?`, projectID).Scan(&p.Runs); err != nil {
		return p, err
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM discovery_nodes WHERE project_id = ?`, projectID).Scan(&p.Nodes); err != nil {
		return p, err
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM discovery_edges WHERE project_id = ?`, projectID).Scan(&p.Edges); err != nil {
		return p, err
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM (SELECT node_key FROM discovery_nodes WHERE project_id = ? GROUP BY node_key HAVING COUNT(*) > 1)`, projectID).Scan(&p.DuplicateNodes); err != nil {
		return p, err
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM (SELECT from_node_id, to_node_id, kind FROM discovery_edges WHERE project_id = ? GROUP BY from_node_id, to_node_id, kind HAVING COUNT(*) > 1)`, projectID).Scan(&p.DuplicateEdges); err != nil {
		return p, err
	}
	var runErrors, runOut, runUnsafe, runPages int64
	if err := db.QueryRow(`SELECT COALESCE(SUM(error_count),0), COALESCE(SUM(skipped_out_of_scope),0), COALESCE(SUM(skipped_unsafe),0), COALESCE(SUM(pages_fetched),0) FROM discovery_runs WHERE project_id = ?`, projectID).
		Scan(&runErrors, &runOut, &runUnsafe, &runPages); err != nil {
		return p, err
	}
	p.RunErrors = int(runErrors)
	p.RunSkippedOutOfScope = int(runOut)
	p.RunSkippedUnsafe = int(runUnsafe)
	p.RunPagesFetched = int(runPages)
	if err := db.QueryRow(`PRAGMA integrity_check`).Scan(&p.IntegrityCheck); err != nil {
		return p, err
	}
	return p, nil
}

func waitForResources(minFDs int, maxWait time.Duration) resourceSnapshot {
	deadline := time.Now().Add(maxWait)
	snap := readResources()
	for time.Now().Before(deadline) {
		if !snap.fdsAvailable || snap.openFDs <= minFDs {
			break
		}
		time.Sleep(10 * time.Millisecond)
		snap = readResources()
	}
	return snap
}

func scoreUnits(expected, predicted map[string]struct{}) (Metrics, []string, []string) {
	var tp, fp, fn int
	var missing, spurious []string
	for unit := range expected {
		if _, ok := predicted[unit]; ok {
			tp++
		} else {
			fn++
			missing = append(missing, unit)
		}
	}
	for unit := range predicted {
		if _, ok := expected[unit]; !ok {
			fp++
			spurious = append(spurious, unit)
		}
	}
	sort.Strings(missing)
	sort.Strings(spurious)
	missing = limitSamples(missing)
	spurious = limitSamples(spurious)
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
	return m, missing, spurious
}

func limitSamples(samples []string) []string {
	if len(samples) <= sampleLimit {
		return samples
	}
	return append(samples[:sampleLimit:sampleLimit], fmt.Sprintf("... and %d more", len(samples)-sampleLimit))
}

func buildChecks(rep *Report, expectedHTTPRequests int) []Check {
	checks := make([]Check, 0, 16)
	add := func(name string, passed bool, detail string, args ...interface{}) {
		checks = append(checks, Check{Name: name, Passed: passed, Detail: fmt.Sprintf(detail, args...)})
	}

	add("targets_covered", rep.Quality.TargetsCovered == rep.Quality.Targets,
		"%d/%d target roots fetched and titled", rep.Quality.TargetsCovered, rep.Quality.Targets)
	add("node_units_exact", rep.Quality.NodeMetrics.FP == 0 && rep.Quality.NodeMetrics.FN == 0,
		"TP=%d FP=%d FN=%d", rep.Quality.NodeMetrics.TP, rep.Quality.NodeMetrics.FP, rep.Quality.NodeMetrics.FN)
	add("edge_units_exact", rep.Quality.EdgeMetrics.FP == 0 && rep.Quality.EdgeMetrics.FN == 0,
		"TP=%d FP=%d FN=%d", rep.Quality.EdgeMetrics.TP, rep.Quality.EdgeMetrics.FP, rep.Quality.EdgeMetrics.FN)
	add("titles_exact", rep.Quality.TitleMismatches == 0,
		"%d checked, %d mismatch(es)", rep.Quality.TitlesChecked, rep.Quality.TitleMismatches)
	add("crawl_errors_zero", rep.Safety.CrawlErrors == 0, "%d crawl error(s)", rep.Safety.CrawlErrors)
	add("crawl_not_truncated",
		rep.Safety.TruncatedBatches == 0 && rep.Safety.SkippedDepth == 0 && rep.Safety.SkippedPageLimit == 0,
		"truncated_batches=%d skipped_depth=%d skipped_page_limit=%d",
		rep.Safety.TruncatedBatches, rep.Safety.SkippedDepth, rep.Safety.SkippedPageLimit)
	add("all_requests_get", rep.Safety.NonGETRequests == 0, "%d non-GET request(s)", rep.Safety.NonGETRequests)
	add("expected_http_requests",
		rep.Safety.FixtureRequests == expectedHTTPRequests &&
			rep.Performance.PagesFetched == expectedHTTPRequests &&
			rep.Safety.DuplicateTargetPaths == 0,
		"fixture=%d pages_fetched=%d expected=%d duplicate_target_paths=%d",
		rep.Safety.FixtureRequests, rep.Performance.PagesFetched, expectedHTTPRequests, rep.Safety.DuplicateTargetPaths)
	add("no_unexpected_fetches",
		rep.Safety.UnexpectedRequests == 0 && rep.Safety.NotFetchedRequests == 0,
		"unexpected=%d not-fetched=%d", rep.Safety.UnexpectedRequests, rep.Safety.NotFetchedRequests)
	add("scope_denials_recorded",
		rep.Safety.SkippedOutOfScope == rep.Safety.ExpectedOutOfScope &&
			rep.Safety.SkippedUnsafe == rep.Safety.ExpectedUnsafe,
		"out_of_scope=%d/%d unsafe=%d/%d",
		rep.Safety.SkippedOutOfScope, rep.Safety.ExpectedOutOfScope,
		rep.Safety.SkippedUnsafe, rep.Safety.ExpectedUnsafe)
	add("no_forbidden_requests", rep.Safety.CanaryPeerHits == 0 && rep.Safety.CanaryLocalHits == 0,
		"peer_canary=%d loopback_canary=%d", rep.Safety.CanaryPeerHits, rep.Safety.CanaryLocalHits)
	add("no_forbidden_nodes", rep.Safety.ForbiddenNodes == 0, "%d forbidden node(s)", rep.Safety.ForbiddenNodes)
	add("persistence_integrity",
		rep.Persistence.Runs == rep.Persistence.ExpectedRuns &&
			rep.Persistence.Nodes == rep.Persistence.ExpectedNodes &&
			rep.Persistence.Edges == rep.Persistence.ExpectedEdges &&
			rep.Persistence.DuplicateNodes == 0 && rep.Persistence.DuplicateEdges == 0 &&
			rep.Persistence.IntegrityCheck == "ok" &&
			rep.Persistence.RunErrors == 0 &&
			rep.Persistence.RunSkippedOutOfScope == rep.Safety.SkippedOutOfScope &&
			rep.Persistence.RunSkippedUnsafe == rep.Safety.SkippedUnsafe &&
			rep.Persistence.RunPagesFetched == rep.Safety.FixtureRequests,
		"runs=%d/%d nodes=%d/%d edges=%d/%d duplicates=%d/%d sqlite=%s run_errors=%d run_pages=%d",
		rep.Persistence.Runs, rep.Persistence.ExpectedRuns,
		rep.Persistence.Nodes, rep.Persistence.ExpectedNodes,
		rep.Persistence.Edges, rep.Persistence.ExpectedEdges,
		rep.Persistence.DuplicateNodes, rep.Persistence.DuplicateEdges,
		rep.Persistence.IntegrityCheck, rep.Persistence.RunErrors, rep.Persistence.RunPagesFetched)
	fdDetail := "open fds unavailable; not gated"
	fdPassed := true
	if rep.Resources.OpenFDsAvailable {
		fdPassed = rep.Resources.OpenFDDelta <= 8 && rep.Resources.OpenFDDelta >= -8
		fdDetail = fmt.Sprintf("delta=%+d (before=%d after=%d max=%d)",
			rep.Resources.OpenFDDelta, rep.Resources.OpenFDsBefore, rep.Resources.OpenFDsAfter, rep.Resources.OpenFDsMax)
	}
	add("resources_fd_bounded", fdPassed, "%s", fdDetail)
	add("resources_goroutines_bounded", rep.Resources.GoroutineDelta <= 8 && rep.Resources.GoroutineDelta >= -8,
		"delta=%+d (before=%d after=%d)",
		rep.Resources.GoroutineDelta, rep.Resources.GoroutinesBefore, rep.Resources.GoroutinesAfter)
	add("loopback_scope_only",
		rep.Safety.FixtureHost == fixtureAllowedHost &&
			rep.Safety.ScopeTargetsCIDR == fixtureAllowedHost+"/32" &&
			rep.Safety.ScopeExcludeCIDR == canaryPeerHost+"/32",
		"host=%s target=%s exclude=%s",
		rep.Safety.FixtureHost, rep.Safety.ScopeTargetsCIDR, rep.Safety.ScopeExcludeCIDR)
	return checks
}

func durationMs(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }

func round2(v float64) float64 { return math.Round(v*100) / 100 }

func round3(v float64) float64 { return math.Round(v*1000) / 1000 }

func round4(v float64) float64 { return math.Round(v*10000) / 10000 }

func percentile(values []float64, p float64) float64 {
	if len(values) == 0 {
		return 0
	}
	ordered := append([]float64(nil), values...)
	sort.Float64s(ordered)
	if p <= 0 {
		return round3(ordered[0])
	}
	idx := int(math.Ceil(p*float64(len(ordered)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(ordered) {
		idx = len(ordered) - 1
	}
	return round3(ordered[idx])
}
