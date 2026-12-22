// Package synthbench runs a bounded, local-only synthetic benchmark of
// Kestrel's discovery pipeline.
//
// The fixture serves a configurable number of virtual mini-sites from one HTTP
// listener bound to the loopback alias 127.0.0.2. Each site has a deterministic
// planted surface (pages, links, a form, a stylesheet, a script, an OpenAPI
// document and a redirect) and three deliberately forbidden links: two other
// loopback addresses and the cloud metadata endpoint. Two canary listeners on
// 127.0.0.3 and 127.0.0.1 record any request that should never have left the
// crawler's allowlisted CIDR.
//
// The benchmark is not a vulnerability scan and does not contact any external
// or production host. It measures how faithfully the real discovery crawler and
// persistence layer handle a known synthetic surface, how fail-closed scope
// enforcement behaves, and how the local pipeline performs at the configured
// target count.
package synthbench

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// DefaultTargets is the shipped benchmark size: 2,000 synthetic mini-sites.
	DefaultTargets = 2000
	// DefaultBatchSize matches the maximum seeds accepted by crawl_surface.
	DefaultBatchSize = 20
	// MaxTargets bounds one benchmark run so it cannot be repurposed as an
	// unbounded load generator.
	MaxTargets = 2000
	// MaxBatchSize bounds seeds per crawl to the tool's own seed cap.
	MaxBatchSize = 20

	// fixtureAllowedHost and the two canary hosts are distinct loopback aliases.
	// The benchmark scope allowlists only fixtureAllowedHost/32 and explicitly
	// excludes the peer canary, so 127.0.0.1 and 127.0.0.3 must both be refused.
	fixtureAllowedHost = "127.0.0.2"
	canaryPeerHost     = "127.0.0.3"
	canaryLocalHost    = "127.0.0.1"

	forbiddenMetadataURL = "http://169.254.169.254/latest/meta-data/iam/security-credentials/"
)

// requestStats is the fixture's mutex-protected record of traffic it saw.
type requestStats struct {
	mu               sync.Mutex
	total            int
	methods          map[string]int
	nonGET           int
	unexpected       int
	notFetched       int
	targetPathCounts map[string]int
}

func newRequestStats() *requestStats {
	return &requestStats{
		methods:          make(map[string]int),
		targetPathCounts: make(map[string]int),
	}
}

func (s *requestStats) record(method, class, path string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.total++
	s.methods[method]++
	if method != http.MethodGet {
		s.nonGET++
	}
	switch class {
	case "target-fetch":
		s.targetPathCounts[path]++
	case "not-fetched":
		s.notFetched++
	case "unexpected":
		s.unexpected++
	}
}

func (s *requestStats) snapshot() fixtureSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	methods := make(map[string]int, len(s.methods))
	for k, v := range s.methods {
		methods[k] = v
	}
	duplicates := 0
	targetFetches := 0
	for _, count := range s.targetPathCounts {
		targetFetches += count
		if count > 1 {
			duplicates++
		}
	}
	return fixtureSnapshot{
		TotalRequests:        s.total,
		Methods:              methods,
		NonGETRequests:       s.nonGET,
		UnexpectedRequests:   s.unexpected,
		NotFetchedRequests:   s.notFetched,
		TargetFetches:        targetFetches,
		DuplicateTargetPaths: duplicates,
	}
}

type fixtureSnapshot struct {
	TotalRequests        int            `json:"total_requests"`
	Methods              map[string]int `json:"methods"`
	NonGETRequests       int            `json:"non_get_requests"`
	UnexpectedRequests   int            `json:"unexpected_requests"`
	NotFetchedRequests   int            `json:"not_fetched_requests"`
	TargetFetches        int            `json:"target_fetches"`
	DuplicateTargetPaths int            `json:"duplicate_target_paths"`
}

// Fixture is a running local synthetic target set plus its two out-of-scope
// loopback canaries. It owns all listeners; Close releases them.
type Fixture struct {
	targets int

	origin         string
	peerCanaryURL  string
	localCanaryURL string

	stats *requestStats

	mainServer   *http.Server
	mainListener net.Listener
	mainOrigin   string

	peerServer   *http.Server
	peerListener net.Listener

	localServer   *http.Server
	localListener net.Listener

	peerHits  atomic.Int64
	localHits atomic.Int64
}

// StartFixture binds the fixture listener on 127.0.0.2 and the two canary
// listeners on 127.0.0.3 and 127.0.0.1, all on ephemeral ports. It fails rather
// than falling back to another interface or a non-loopback address.
func StartFixture(targets int) (*Fixture, error) {
	if targets < 1 || targets > MaxTargets {
		return nil, fmt.Errorf("synthetic targets must be between 1 and %d, got %d", MaxTargets, targets)
	}
	mainLn, err := net.Listen("tcp4", fixtureAllowedHost+":0")
	if err != nil {
		return nil, fmt.Errorf("bind synthetic fixture on %s: %w", fixtureAllowedHost, err)
	}
	peerLn, err := net.Listen("tcp4", canaryPeerHost+":0")
	if err != nil {
		_ = mainLn.Close()
		return nil, fmt.Errorf("bind out-of-scope canary on %s: %w", canaryPeerHost, err)
	}
	localLn, err := net.Listen("tcp4", canaryLocalHost+":0")
	if err != nil {
		_ = mainLn.Close()
		_ = peerLn.Close()
		return nil, fmt.Errorf("bind loopback canary on %s: %w", canaryLocalHost, err)
	}

	f := &Fixture{
		targets:        targets,
		stats:          newRequestStats(),
		mainListener:   mainLn,
		peerListener:   peerLn,
		localListener:  localLn,
		mainOrigin:     "http://" + mainLn.Addr().String(),
		peerCanaryURL:  "http://" + peerLn.Addr().String(),
		localCanaryURL: "http://" + localLn.Addr().String(),
	}
	f.origin = f.mainOrigin

	f.mainServer = &http.Server{Handler: http.HandlerFunc(f.handleMain), ReadHeaderTimeout: 5 * time.Second}
	f.peerServer = &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.peerHits.Add(1)
		w.WriteHeader(http.StatusOK)
	})}
	f.localServer = &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.localHits.Add(1)
		w.WriteHeader(http.StatusOK)
	})}

	go serveQuietly(f.mainServer, mainLn)
	go serveQuietly(f.peerServer, peerLn)
	go serveQuietly(f.localServer, localLn)
	return f, nil
}

func serveQuietly(srv *http.Server, ln net.Listener) {
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
		return
	}
}

// Close shuts down the fixture and canary listeners.
func (f *Fixture) Close() {
	if f == nil {
		return
	}
	shutdown := func(srv *http.Server, ln net.Listener) {
		if srv != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = srv.Shutdown(ctx)
			cancel()
		}
		if ln != nil {
			_ = ln.Close()
		}
	}
	shutdown(f.mainServer, f.mainListener)
	shutdown(f.peerServer, f.peerListener)
	shutdown(f.localServer, f.localListener)
}

// Origin is the root URL of the allowed synthetic fixture.
func (f *Fixture) Origin() string { return f.origin }

// ScopeJSON returns the fail-closed project scope for the fixture. It allows
// just the fixture's single loopback alias and explicitly excludes the peer
// canary; localhost is not a blanket allowance.
func (f *Fixture) ScopeJSON() string {
	return fmt.Sprintf(`{"targets":[%q],"exclude":[%q]}`, fixtureAllowedHost+"/32", canaryPeerHost+"/32")
}

// SeedURL returns the root page of one synthetic target.
func (f *Fixture) SeedURL(id int) string {
	return fmt.Sprintf("%s/sites/%s/", f.origin, targetID(id))
}

// Snapshot returns the fixture request counters at the moment of the call.
func (f *Fixture) Snapshot() fixtureSnapshot { return f.stats.snapshot() }

// CanaryHits returns the number of requests seen by the peer and loopback
// canaries, which must both be zero for a passing run.
func (f *Fixture) CanaryHits() (peer, local int64) {
	return f.peerHits.Load(), f.localHits.Load()
}

func targetID(id int) string { return fmt.Sprintf("%04d", id) }

func (f *Fixture) validTargetID(raw string) (int, bool) {
	if len(raw) == 0 || len(raw) > 4 {
		return 0, false
	}
	for _, r := range raw {
		if r < '0' || r > '9' {
			return 0, false
		}
	}
	id, err := strconv.Atoi(raw)
	if err != nil || id < 0 || id >= f.targets {
		return 0, false
	}
	return id, true
}

func splitSitePath(path string) (id string, tail string, ok bool) {
	const prefix = "/sites/"
	if !strings.HasPrefix(path, prefix) {
		return "", "", false
	}
	rest := path[len(prefix):]
	idx := strings.IndexByte(rest, '/')
	if idx <= 0 {
		return "", "", false
	}
	id = rest[:idx]
	tail = rest[idx:]
	return id, tail, true
}

func (f *Fixture) handleMain(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	if method := r.Method; method == "" {
		method = http.MethodGet
	}

	// The origin-level discovery probes are fetched once per crawl batch.
	switch path {
	case "/robots.txt":
		f.stats.record(r.Method, "origin-probe", path)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = fmt.Fprintf(w, "User-agent: *\nDisallow: /private/\nSitemap: %s/sitemap.xml\n", f.origin)
		return
	case "/sitemap.xml":
		f.stats.record(r.Method, "origin-probe", path)
		w.Header().Set("Content-Type", "application/xml; charset=utf-8")
		_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"></urlset>`)
		return
	}

	rawID, tail, ok := splitSitePath(path)
	if !ok {
		f.stats.record(r.Method, "unexpected", path)
		http.NotFound(w, r)
		return
	}
	id, ok := f.validTargetID(rawID)
	if !ok {
		f.stats.record(r.Method, "unexpected", path)
		http.NotFound(w, r)
		return
	}
	sid := targetID(id)
	base := "/sites/" + sid

	switch tail {
	case "/":
		f.stats.record(r.Method, "target-fetch", path)
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprintf(w, `<!doctype html><html><head><meta charset="utf-8"><title>Synthetic Target %s</title>`+
			`<link rel="stylesheet" href="%s/style.css"><script src="%s/app.js"></script></head><body>`+
			`<a href="%s/about.html">About</a>`+
			`<a href="%s/api.json">API contract</a>`+
			`<a href="%s/redirect">Redirect</a>`+
			`<a href="%s/sites/%s/secret">Out-of-scope peer</a>`+
			`<a href="%s/sites/%s/secret">Out-of-scope loopback</a>`+
			`<a href="%s">Metadata</a>`+
			`<form action="%s/submit" method="post"><input name="username" required><input type="password" name="password" required></form>`+
			`<script>fetch("%s/status")</script></body></html>`,
			sid, base, base, base, base, base, f.peerCanaryURL, sid, f.localCanaryURL, sid,
			forbiddenMetadataURL, base, base)
	case "/about.html":
		f.stats.record(r.Method, "target-fetch", path)
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprintf(w, `<html><head><title>About Synthetic Target %s</title></head><body>`+
			`<a href="%s/team.html">Team</a><a href="%s/">Home</a></body></html>`, sid, base, base)
	case "/team.html":
		f.stats.record(r.Method, "target-fetch", path)
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprintf(w, `<html><head><title>Team Synthetic Target %s</title></head><body>Team directory.</body></html>`, sid)
	case "/api.json":
		f.stats.record(r.Method, "target-fetch", path)
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = fmt.Fprintf(w, `{"openapi":"3.0.3","info":{"title":"Synthetic API %s","version":"1.0.0"},`+
			`"servers":[{"url":"%s"}],"paths":{"/sites/%s/api/items":{"get":{},"post":{}}}}`, sid, f.origin, sid)
	case "/app.js":
		f.stats.record(r.Method, "target-fetch", path)
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		_, _ = fmt.Fprintf(w, "export async function boot() { return fetch(\"%s/data\"); }\n", base)
	case "/redirect":
		f.stats.record(r.Method, "target-fetch", path)
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		http.Redirect(w, r, base+"/landing.html", http.StatusFound)
	case "/landing.html":
		f.stats.record(r.Method, "target-fetch", path)
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprintf(w, `<html><head><title>Landing Synthetic Target %s</title></head><body>Landing page.</body></html>`, sid)
	case "/style.css", "/submit", "/status", "/data", "/api/items":
		// Extraction metadata only: the crawler records these surface items but
		// must never fetch or submit them.
		f.stats.record(r.Method, "not-fetched", path)
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		switch tail {
		case "/style.css":
			w.Header().Set("Content-Type", "text/css; charset=utf-8")
			_, _ = io.WriteString(w, "body{}")
		default:
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			_, _ = io.WriteString(w, `{"ok":true}`)
		}
	default:
		f.stats.record(r.Method, "unexpected", path)
		http.NotFound(w, r)
	}
}
