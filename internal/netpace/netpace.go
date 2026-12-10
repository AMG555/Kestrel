// Package netpace is the outbound "noise governor" for requests Kestrel itself
// sends to a target: a per-host token bucket, a jitter, global and per-host
// in-flight caps, and a bounded backoff after a 429/503 (honoring Retry-After).
// It exists so a Kestrel run can be a polite — and therefore defensible —
// scanner instead of a burst of connections a target's operators will rightly
// rate-limit or block.
//
// The zero profile ("off") is a strict passthrough: requests and timing are
// unchanged, so the feature is inert until an operator opts in. The package is
// deliberately transport-agnostic: callers pace a connection (Acquire around a
// dial) or a whole request (WrapTransport), and the governor holds no global
// state of its own.
package netpace

import (
	"context"
	"math"
	"math/rand"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// MaxJitter caps how long a single send may be delayed by jitter.
const MaxJitter = 250 * time.Millisecond

// Profile is one noise level. The zero value is "off".
type Profile struct {
	Name       string
	RPS        float64       // token refill per host, requests per second; <=0 = off
	Burst      int           // bucket size per host
	MaxPerHost int           // in-flight requests per host (<=1 = 1)
	MaxGlobal  int           // in-flight requests across all hosts (<=0 = uncapped)
	Jitter     float64       // each send waits a uniform [0, min(Jitter/RPS, MaxJitter)]
	MaxRetries int           // retries after a 429/503 (bodiless GET/HEAD/OPTIONS only)
	BaseDelay  time.Duration // backoff without Retry-After
	MaxDelay   time.Duration // cap of one backoff; a longer Retry-After is honored up to this
}

// Profiles are the selectable values of security.egress_noise_profile besides
// "off" (the default).
var Profiles = map[string]Profile{
	"quiet":      {Name: "quiet", RPS: 2, Burst: 4, MaxPerHost: 1, MaxGlobal: 8, Jitter: 0.5, MaxRetries: 3, BaseDelay: 2 * time.Second, MaxDelay: time.Minute},
	"balanced":   {Name: "balanced", RPS: 5, Burst: 10, MaxPerHost: 2, MaxGlobal: 16, Jitter: 0.2, MaxRetries: 3, BaseDelay: time.Second, MaxDelay: 30 * time.Second},
	"aggressive": {Name: "aggressive", RPS: 20, Burst: 40, MaxPerHost: 4, MaxGlobal: 32, Jitter: 0.1, MaxRetries: 2, BaseDelay: 500 * time.Millisecond, MaxDelay: 10 * time.Second},
}

// ProfileByName returns the profile named by name (off, quiet, balanced or
// aggressive, any case); ok is false for any other name. An unknown name is
// reported as off so a typo can never make the governor stricter than intended.
func ProfileByName(name string) (Profile, bool) {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" || name == "off" {
		return Profile{Name: "off"}, true
	}
	p, ok := Profiles[name]
	if !ok {
		return Profile{Name: "off"}, false
	}
	return p, true
}

// hostState is the per-host bucket and counters.
type hostState struct {
	tokens   float64
	last     time.Time
	resumeAt time.Time // set by Backoff; Acquire sleeps until then
	streak   int       // consecutive backoffs, for exponential growth
	sent     int64
	backoffs int64
}

// Governor paces outbound traffic for one profile. It is safe for concurrent
// use. A nil *Governor is an enabled=false governor: every method is a no-op.
type Governor struct {
	p     Profile
	now   func() time.Time
	sleep func(context.Context, time.Duration) error

	mu       sync.Mutex
	hosts    map[string]*hostState
	global   chan struct{}
	hostGate sync.Map // key: host string, value: chan struct{} (per-host in-flight cap)

	skipMu sync.RWMutex
	// skip, when non-nil, marks hosts that must never be paced (model
	// providers, alert bots, loopback). It is set by the wiring layer from the
	// egress guard's exemption list, so politeness never slows the
	// infrastructure that is not the target.
	skip func(string) bool
}

// New returns a governor for p using the real clock. An off profile yields a
// disabled governor.
func New(p Profile) *Governor {
	return NewWithClock(p, time.Now, sleepCtx)
}

// NewWithClock builds a governor with injected time and sleep, so the pacing
// decision is deterministic in tests.
func NewWithClock(p Profile, now func() time.Time, sleep func(context.Context, time.Duration) error) *Governor {
	if now == nil {
		now = time.Now
	}
	if sleep == nil {
		sleep = sleepCtx
	}
	g := &Governor{p: p, now: now, sleep: sleep, hosts: map[string]*hostState{}}
	if p.MaxGlobal > 0 {
		g.global = make(chan struct{}, p.MaxGlobal)
	}
	return g
}

// Enabled reports whether the governor paces anything.
func (g *Governor) Enabled() bool { return g != nil && g.p.RPS > 0 }

// Profile returns the governor's profile.
func (g *Governor) Profile() Profile {
	if g == nil {
		return Profile{Name: "off"}
	}
	return g.p
}

// SetSkip installs the predicate that marks hosts which must never be paced.
func (g *Governor) SetSkip(skip func(string) bool) {
	if g == nil {
		return
	}
	g.skipMu.Lock()
	g.skip = skip
	g.skipMu.Unlock()
}

func (g *Governor) shouldSkip(host string) bool {
	g.skipMu.RLock()
	fn := g.skip
	g.skipMu.RUnlock()
	return fn != nil && fn(host)
}

// Acquire takes an in-flight slot (per host and, if configured, global), waits
// for a rate token plus the jitter, and returns a release function the caller
// must call when the request finishes. An error means ctx ended first.
func (g *Governor) Acquire(ctx context.Context, host string) (func(), error) {
	if !g.Enabled() {
		return func() {}, nil
	}
	host = CanonicalHost(host)
	if g.shouldSkip(host) {
		return func() {}, nil
	}

	releaseHost, err := g.takeSlot(ctx, g.hostGateFor(host), g.p.MaxPerHost)
	if err != nil {
		return nil, err
	}
	releaseGlobal, err := g.takeSlot(ctx, g.global, g.p.MaxGlobal)
	if err != nil {
		releaseHost()
		return nil, err
	}
	release := func() {
		releaseGlobal()
		releaseHost()
	}

	if err := g.Pace(ctx, host); err != nil {
		release()
		return nil, err
	}
	return release, nil
}

// Pace reserves a rate token for host plus the jitter and the current backoff,
// and sleeps that long. It takes no in-flight slot, so it is also usable at a
// dial chokepoint (where the connection, not a whole request, is the unit).
func (g *Governor) Pace(ctx context.Context, host string) error {
	if !g.Enabled() {
		return nil
	}
	host = CanonicalHost(host)
	if g.shouldSkip(host) {
		return nil
	}
	return g.sleep(ctx, g.ReserveDelay(host))
}

// ReserveDelay updates the host's bucket for the current time and returns how
// long a sender should wait: the token deficit, the jitter, and any active
// backoff. It exists so tests can assert the pacing decision without sleeping.
func (g *Governor) ReserveDelay(host string) time.Duration {
	if !g.Enabled() {
		return 0
	}
	host = CanonicalHost(host)
	now := g.now()

	g.mu.Lock()
	h := g.hosts[host]
	if h == nil {
		h = &hostState{tokens: float64(g.burst()), last: now}
		g.hosts[host] = h
	}
	burst := float64(g.burst())
	if elapsed := now.Sub(h.last).Seconds(); elapsed > 0 {
		h.tokens = math.Min(burst, h.tokens+rpsSeconds(g.p.RPS, elapsed))
	}
	h.last = now
	var tokenWait time.Duration
	if h.tokens >= 1 {
		h.tokens--
	} else {
		need := 1 - h.tokens
		h.tokens = 0
		tokenWait = scaleDuration(need / g.p.RPS)
	}
	h.sent++
	backoffWait := time.Duration(0)
	if h.resumeAt.After(now) {
		backoffWait = h.resumeAt.Sub(now)
	}
	g.mu.Unlock()

	jitter := g.jitter()
	if tokenWait > jitter {
		return tokenWait + backoffWait
	}
	return jitter + backoffWait
}

// Backoff records that host returned a rate-limit/unavailable signal and
// suspends further sends to it. retryAfter is the server's Retry-After (0 when
// absent); it is honored up to MaxDelay, otherwise BaseDelay grows
// exponentially with the consecutive-backoff count.
func (g *Governor) Backoff(host string, retryAfter time.Duration) {
	if !g.Enabled() {
		return
	}
	host = CanonicalHost(host)
	now := g.now()

	g.mu.Lock()
	defer g.mu.Unlock()
	h := g.hosts[host]
	if h == nil {
		h = &hostState{last: now}
		g.hosts[host] = h
	}
	h.backoffs++
	delay := retryAfter
	if delay <= 0 {
		delay = g.p.BaseDelay * time.Duration(1<<min(h.streak, 5))
	}
	if g.p.MaxDelay > 0 && delay > g.p.MaxDelay {
		delay = g.p.MaxDelay
	}
	h.streak++
	if resume := now.Add(delay); resume.After(h.resumeAt) {
		h.resumeAt = resume
	}
}

// NoteSuccess clears the host's backoff streak after a request the target
// accepted.
func (g *Governor) NoteSuccess(host string) {
	if !g.Enabled() {
		return
	}
	host = CanonicalHost(host)
	g.mu.Lock()
	if h := g.hosts[host]; h != nil {
		h.streak = 0
		h.resumeAt = time.Time{}
	}
	g.mu.Unlock()
}

// HostStat is a read-only snapshot of one host's counters.
type HostStat struct {
	Host     string `json:"host"`
	Sent     int64  `json:"sent"`
	Backoffs int64  `json:"backoffs"`
}

// Stats returns the profile name, total sends and per-host counters, so the
// pacing can be surfaced in system info.
func (g *Governor) Stats() (profile string, totalSent int64, hosts []HostStat) {
	if g == nil {
		return "off", 0, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for host, h := range g.hosts {
		hosts = append(hosts, HostStat{Host: host, Sent: h.sent, Backoffs: h.backoffs})
		totalSent += h.sent
	}
	return g.p.Name, totalSent, hosts
}

func (g *Governor) burst() int {
	if g.p.Burst > 0 {
		return g.p.Burst
	}
	return 1
}

func (g *Governor) jitter() time.Duration {
	if g.p.Jitter <= 0 || g.p.RPS <= 0 {
		return 0
	}
	max := time.Duration(g.p.Jitter / g.p.RPS * float64(time.Second))
	if max > MaxJitter {
		max = MaxJitter
	}
	if max <= 0 {
		return 0
	}
	return time.Duration(rand.Int63n(int64(max) + 1))
}

func (g *Governor) hostGateFor(host string) chan struct{} {
	if g.p.MaxPerHost <= 0 {
		return nil
	}
	if v, ok := g.hostGate.Load(host); ok {
		return v.(chan struct{})
	}
	gate := make(chan struct{}, g.p.MaxPerHost)
	actual, _ := g.hostGate.LoadOrStore(host, gate)
	return actual.(chan struct{})
}

// takeSlot acquires one slot from a counting semaphore channel, or returns nil
// immediately when the cap is disabled (ch == nil).
func (g *Governor) takeSlot(ctx context.Context, ch chan struct{}, cap int) (func(), error) {
	if ch == nil || cap <= 0 {
		return func() {}, nil
	}
	select {
	case ch <- struct{}{}:
		return func() { <-ch }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// CanonicalHost reduces a host:port (or URL host) to a lowercase bare host for
// bucketing, so 10.0.0.1:443 and 10.0.0.1 share one bucket.
func CanonicalHost(host string) string {
	host = strings.TrimSpace(host)
	if host == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.ToLower(host)
}

func rpsSeconds(rps, seconds float64) float64 { return rps * seconds }

func scaleDuration(seconds float64) time.Duration {
	if seconds <= 0 {
		return 0
	}
	return time.Duration(seconds * float64(time.Second))
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// RetryAfterDelay parses a Retry-After header value: either delta-seconds or an
// HTTP date. It returns 0 when absent or unparseable.
func RetryAfterDelay(value string, now time.Time) time.Duration {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0
	}
	if secs, err := strconv.Atoi(value); err == nil {
		if secs < 0 {
			return 0
		}
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(value); err == nil {
		if d := t.Sub(now); d > 0 {
			return d
		}
	}
	return 0
}
