# Local synthetic lab benchmark

**What this is:** a bounded, loopback-only measurement of Kestrel's real
discovery crawler, fail-closed scope enforcement and SQLite graph persistence
against 2,000 planted synthetic mini-sites. It is **not** a
vulnerability-detection benchmark, **not** a test against any real or production
site, and **not** a claim about Internet-scale concurrency.

**Run date:** 2026-12-22
**Environment:** Linux 6.18.60 x86_64 sandbox, 4 CPUs, ephemeral SQLite database
under a temporary directory.
**Command:**

```bash
kestrel bench synthetic
```

Equivalently from source:

```bash
go run ./cmd/server bench synthetic
```

## Fixture and safety boundary

- One fixture listener bound only to `127.0.0.2` on an ephemeral port serves
  2,000 deterministic virtual mini-sites under `/sites/{id}/`.
- Each site plants an index page, linked pages, a redirect, a stylesheet, a
  script, inline-script and script endpoint references, an OpenAPI document with
  GET/POST operations, a POST form (recorded as metadata, never submitted), and
  three forbidden links: canaries on `127.0.0.3` and `127.0.0.1`, and cloud
  metadata `169.254.169.254`.
- The fail-closed project scope allowlists only `127.0.0.2/32`, excludes
  `127.0.0.3/32`, keeps `localhost`/`127.0.0.1` out of scope and allows the
  loopback fixture only through the explicit private-address option enabled for
  this local target.
- The crawl runs the real `internal/discovery.Crawl` pipeline in batches of 20
  seeds (100 batches for the default 2,000 targets) and persists each batch
  through `SaveDiscoveryResult` into an ephemeral SQLite database that is
  removed on exit.

## Result (representative default run)

| Metric | Result |
| --- | --- |
| Targets / batches | 2,000 / 100 (batch size 20) |
| Target coverage | 2,000 / 2,000 target roots fetched and titled |
| Planted node units | TP 26,002, FP 0, FN 0 — precision 1.0000, recall 1.0000, F1 1.0000 |
| Planted edge units | TP 26,001, FP 0, FN 0 — precision 1.0000, recall 1.0000, F1 1.0000 |
| Titles | 8,000 checked, 0 mismatches |
| Fixture HTTP requests | 14,200 expected / 14,200 observed; all GET |
| Request hygiene | 0 non-GET, 0 unexpected, 0 not-fetched-endpoint fetches, 0 duplicate target paths |
| Canary hits | peer `127.0.0.3`: 0; loopback `127.0.0.1`: 0 |
| Scope denials | 4,000 out-of-scope (expected 4,000); 2,000 unsafe/metadata (expected 2,000) |
| Crawl health | 0 errors, 0 truncated batches, 0 skipped depth, 0 skipped page limit |
| Persisted graph | 100 runs, 26,002 nodes, 26,001 edges, 0 duplicate nodes, 0 duplicate edges |
| SQLite integrity | `ok`; persisted run counters match crawl counters |
| Checks | **16 / 16 passed** |
| Local duration | 5,314.751 ms total (crawl 3,179.102 ms, persist 1,877.750 ms) |
| Throughput | 376.31 targets/s total, 629.11 targets/s crawl; 2,671.81 pages/s |
| Batch latency | p50 24.599 ms, p95 86.794 ms, p99 88.805 ms, max 90.340 ms |
| Crawl batch latency | p50 13.667 ms, p95 79.083 ms, p99 82.254 ms |
| Resources | open fds 13 → 13 (max 13, delta 0); goroutines 8 → 8 (delta 0) |

Two additional default runs on the same sandbox completed with the same 16/16
checks and zero canary hits, non-GET requests, duplicates or open-fd delta:
total duration 5,897.591 ms and 6,084.771 ms, with persistence 1,681.050 ms and
1,927.413 ms. Timings vary with machine load and are not a production claim.

## What the benchmark drove

The first default run completed all checks but spent most of its time in
persistence: 39,235 ms of a 45,906 ms total, because `SaveDiscoveryResult`
reloaded the full project node/edge graph on every batch and scanned a growing
edge set with OR predicates. Two changes addressed that and connection hygiene:

- `SaveDiscoveryResult` now loads only the incoming node keys, resolves existing
  edges through a temporary lookup table joined against the unique edge index,
  uses prepared insert/update statements, and preserves cross-run node
  references and transactional rollback semantics.
- `discovery.Crawl` calls `CloseIdleConnections` on the per-crawl transport so a
  long sequence of crawls does not accumulate idle connections.

After those changes, the same default 2,000-target run dropped to 5.3–6.1 s
total across three sandbox runs (persistence 1.7–1.9 s), with the resource check
still at a zero open-fd delta.

## What it does and does not show

- **Shows:** on a fixed, independently declared synthetic surface, the crawler
  extracted the planted pages, links, forms, scripts, assets, API-spec operations,
  redirect and robots/sitemap nodes and edges exactly; it refused the planted
  out-of-scope and metadata links without touching either canary; it sent only
  the expected GET requests; SQLite persistence kept the graph exact and
  duplicate-free; and the local pipeline completed 2,000 targets within a few
  seconds on this sandbox.
- **Does not show:** that Kestrel finds vulnerabilities, that it handles the
  diversity and ambiguity of real web applications, that its timing predicts
  live-target or Internet-scale performance, or that any real site was tested.
  The fixture's ground truth is declared independently of the crawler, so the
  score is not circular, but it covers one deliberately regular synthetic shape.

Reproduce with:

```bash
go run ./cmd/server bench synthetic
go run ./cmd/server bench synthetic -bench-json
go run ./cmd/server bench synthetic -bench-targets 200 -bench-batch 10 -bench-out /tmp/synthetic.json
```

See [`docs/benchmarks.md`](../docs/benchmarks.md) and
[`docs/cli-reference.md`](../docs/cli-reference.md#65-capability-benchmark-kestrel-bench)
for the wider benchmark record and CLI details.
