package netpace

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// fakeClock is a manual clock so pacing decisions are deterministic.
type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time          { return c.t }
func (c *fakeClock) advance(d time.Duration) { c.t = c.t.Add(d) }

// recordSleep returns a sleep func that records the requested durations and
// advances the clock, so a test can assert pacing without waiting.
func recordSleep(c *fakeClock) (func(context.Context, time.Duration) error, *[]time.Duration) {
	var slept []time.Duration
	return func(ctx context.Context, d time.Duration) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		slept = append(slept, d)
		c.advance(d)
		return nil
	}, &slept
}

func TestProfileByName(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"", "off", "OFF", " quiet ", "Balanced", "aggressive"} {
		p, ok := ProfileByName(name)
		if !ok {
			t.Fatalf("ProfileByName(%q) reported unknown", name)
		}
		if strings.TrimSpace(strings.ToLower(name)) == "" || strings.EqualFold(strings.TrimSpace(name), "off") {
			if p.RPS != 0 {
				t.Fatalf("ProfileByName(%q) should be off, got %+v", name, p)
			}
			continue
		}
		if p.RPS <= 0 {
			t.Fatalf("ProfileByName(%q) = %+v, want a paced profile", name, p)
		}
	}
	// An unknown name must degrade to off (a typo can never make pacing
	// stricter than intended), and must be reported as unknown.
	if p, ok := ProfileByName("turbo"); ok || p.RPS != 0 {
		t.Fatalf("ProfileByName(turbo) = %+v, ok=%v; want off,false", p, ok)
	}
}

func TestOffProfileIsPassthrough(t *testing.T) {
	t.Parallel()
	g := New(Profile{})
	if g.Enabled() {
		t.Fatal("zero profile must be disabled")
	}
	release, err := g.Acquire(context.Background(), "10.0.0.1:443")
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	release()
	if err := g.Pace(context.Background(), "10.0.0.1:443"); err != nil {
		t.Fatalf("Pace: %v", err)
	}
	if d := g.ReserveDelay("10.0.0.1:443"); d != 0 {
		t.Fatalf("disabled ReserveDelay = %v, want 0", d)
	}

	// WrapTransport must return the base unchanged when no governor is active.
	base := &countingTransport{}
	if got := WrapTransport(base, g); got != base {
		t.Fatalf("WrapTransport with a disabled governor returned a wrapper")
	}
	if got := WrapTransport(base, nil); got != base {
		t.Fatalf("WrapTransport with a nil governor returned a wrapper")
	}

	var nilG *Governor
	if nilG.Enabled() {
		t.Fatal("nil governor must be disabled")
	}
	nr, err := nilG.Acquire(context.Background(), "h")
	if err != nil {
		t.Fatalf("nil Acquire: %v", err)
	}
	nr()
	if profile, sent, hosts := nilG.Stats(); profile != "off" || sent != 0 || hosts != nil {
		t.Fatalf("nil Stats = %q,%d,%v", profile, sent, hosts)
	}
}

func TestReserveDelayRefillsTokens(t *testing.T) {
	t.Parallel()
	clk := &fakeClock{t: time.Unix(0, 0)}
	sleep, _ := recordSleep(clk)
	g := NewWithClock(Profile{Name: "t", RPS: 1, Burst: 1, MaxPerHost: 1, MaxGlobal: 0}, clk.now, sleep)

	// First request spends the burst token: no deficit wait, no jitter.
	if d := g.ReserveDelay("t"); d != 0 {
		t.Fatalf("first ReserveDelay = %v, want 0", d)
	}
	// Second request at the same instant: one token short, RPS=1 -> 1s.
	if d := g.ReserveDelay("t"); d != time.Second {
		t.Fatalf("second ReserveDelay = %v, want 1s", d)
	}
	// After a second has passed the bucket has refilled.
	clk.advance(time.Second)
	if d := g.ReserveDelay("t"); d != 0 {
		t.Fatalf("ReserveDelay after refill = %v, want 0", d)
	}
}

func TestJitterIsBounded(t *testing.T) {
	t.Parallel()
	clk := &fakeClock{t: time.Unix(0, 0)}
	g := NewWithClock(Profile{Name: "t", RPS: 10, Burst: 1, MaxPerHost: 1, Jitter: 0.5}, clk.now, func(context.Context, time.Duration) error { return nil })
	// Jitter ceiling is Jitter/RPS = 0.05s.
	for i := 0; i < 50; i++ {
		d := g.ReserveDelay("t")
		if d < 0 || d > 50*time.Millisecond {
			t.Fatalf("jittered delay %v out of [0,50ms]", d)
		}
		clk.advance(time.Second) // refill so the token deficit stays 0
	}
}

func TestPaceSkipsExemptHosts(t *testing.T) {
	t.Parallel()
	clk := &fakeClock{t: time.Unix(0, 0)}
	sleep, slept := recordSleep(clk)
	g := NewWithClock(Profile{Name: "t", RPS: 1, Burst: 1, MaxPerHost: 1, Jitter: 0}, clk.now, sleep)
	g.SetSkip(func(host string) bool { return host == "api.openai.com" })

	// A skipped host is never paced, however many times it is asked.
	for i := 0; i < 5; i++ {
		if err := g.Pace(context.Background(), "api.openai.com:443"); err != nil {
			t.Fatalf("Pace: %v", err)
		}
	}
	if len(*slept) != 0 {
		t.Fatalf("exempt host was paced: %v", *slept)
	}
	// A target host is paced (second find spends the burst then waits).
	_ = g.Pace(context.Background(), "10.0.0.9:80")
	_ = g.Pace(context.Background(), "10.0.0.9:80")
	if len(*slept) != 2 || (*slept)[1] != time.Second {
		t.Fatalf("target host sleeps = %v, want [0 1s]", *slept)
	}
}

func TestBackoffHonorsRetryAfterAndGrows(t *testing.T) {
	t.Parallel()
	clk := &fakeClock{t: time.Unix(0, 0)}
	g := NewWithClock(Profile{Name: "t", RPS: 10000, Burst: 5, BaseDelay: time.Second, MaxDelay: 10 * time.Second, MaxPerHost: 1}, clk.now, func(context.Context, time.Duration) error { return nil })

	// First backoff with no Retry-After uses BaseDelay.
	g.Backoff("t", 0)
	if _, _, hosts := g.Stats(); len(hosts) != 1 || hosts[0].Backoffs != 1 {
		t.Fatalf("backoff not recorded: %+v", hosts)
	}
	// Retry-After is honored, capped at MaxDelay.
	g.Backoff("t", time.Minute)
	// A positive Retry-After beyond MaxDelay is clamped: the resume window must
	// not exceed MaxDelay from now.
	if d := g.ReserveDelay("t"); d > 10*time.Second+time.Millisecond {
		t.Fatalf("backoff wait %v exceeded MaxDelay", d)
	}
	// NoteSuccess clears the streak and the resume window.
	g.NoteSuccess("t")
	if d := g.ReserveDelay("t"); d > time.Millisecond {
		t.Fatalf("wait after NoteSuccess = %v, want ~0", d)
	}
}

func TestRetryAfterDelayParsing(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		in   string
		want time.Duration
	}{
		{"", 0},
		{"  ", 0},
		{"12", 12 * time.Second},
		{"0", 0},
		{"-3", 0},
		{"nonsense", 0},
		{now.Add(30 * time.Second).Format(http.TimeFormat), 30 * time.Second},
		{now.Add(-30 * time.Second).Format(http.TimeFormat), 0},
	}
	for _, c := range cases {
		if got := RetryAfterDelay(c.in, now); got != c.want {
			t.Fatalf("RetryAfterDelay(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestCanonicalHost(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"10.0.0.1:443":     "10.0.0.1",
		"Example.COM:8080": "example.com",
		"[::1]:80":         "::1",
		" host ":           "host",
		"":                 "",
	}
	for in, want := range cases {
		if got := CanonicalHost(in); got != want {
			t.Fatalf("CanonicalHost(%q) = %q, want %q", in, got, want)
		}
	}
}

// countingTransport records calls and returns a scripted status per call.
type countingTransport struct {
	calls  int
	status []int
	header []http.Header
}

func (c *countingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	status := http.StatusOK
	if c.calls < len(c.status) {
		status = c.status[c.calls]
	}
	hdr := http.Header{}
	if c.calls < len(c.header) && c.header[c.calls] != nil {
		hdr = c.header[c.calls]
	}
	c.calls++
	return &http.Response{
		StatusCode: status,
		Header:     hdr,
		Body:       io.NopCloser(strings.NewReader("body")),
		Request:    req,
	}, nil
}

func TestWrapTransportRetriesThrottledGET(t *testing.T) {
	t.Parallel()
	clk := &fakeClock{t: time.Unix(0, 0)}
	sleep, slept := recordSleep(clk)
	g := NewWithClock(Profile{Name: "t", RPS: 1000, Burst: 100, MaxPerHost: 2, MaxGlobal: 0, MaxRetries: 3, BaseDelay: time.Millisecond, MaxDelay: time.Second}, clk.now, sleep)

	base := &countingTransport{status: []int{http.StatusServiceUnavailable, http.StatusOK}}
	rt := WrapTransport(base, g)
	if rt == base {
		t.Fatal("an enabled governor must wrap the transport")
	}
	req, _ := http.NewRequest(http.MethodGet, "http://10.0.0.5/x", nil)
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200 after retry", resp.StatusCode)
	}
	if base.calls != 2 {
		t.Fatalf("transport calls = %d, want 2 (one throttle + one retry)", base.calls)
	}
	if len(*slept) == 0 {
		t.Fatal("a retry backoff should have slept")
	}
	if _, _, hosts := g.Stats(); len(hosts) != 1 || hosts[0].Backoffs != 1 {
		t.Fatalf("throttle not recorded: %+v", hosts)
	}
}

func TestWrapTransportDoesNotRetryThrottledPOST(t *testing.T) {
	t.Parallel()
	clk := &fakeClock{t: time.Unix(0, 0)}
	sleep, _ := recordSleep(clk)
	g := NewWithClock(Profile{Name: "t", RPS: 1000, Burst: 100, MaxPerHost: 2, MaxRetries: 3}, clk.now, sleep)

	base := &countingTransport{status: []int{http.StatusTooManyRequests, http.StatusOK}}
	rt := WrapTransport(base, g)
	req, _ := http.NewRequest(http.MethodPost, "http://10.0.0.5/x", strings.NewReader("payload"))
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want the 429 returned unchanged (POST must not be retried)", resp.StatusCode)
	}
	if base.calls != 1 {
		t.Fatalf("transport calls = %d, want 1", base.calls)
	}
}

func TestWrapTransportRetryAfterHeaderPausesHost(t *testing.T) {
	t.Parallel()
	clk := &fakeClock{t: time.Unix(0, 0)}
	sleep, slept := recordSleep(clk)
	g := NewWithClock(Profile{Name: "t", RPS: 1000, Burst: 100, MaxRetries: 5, MaxPerHost: 2, BaseDelay: time.Millisecond, MaxDelay: 10 * time.Second}, clk.now, sleep)

	hdr := http.Header{"Retry-After": []string{"2"}}
	base := &countingTransport{status: []int{http.StatusTooManyRequests, http.StatusOK}, header: []http.Header{hdr, nil}}
	rt := WrapTransport(base, g)
	req, _ := http.NewRequest(http.MethodGet, "http://10.0.0.6/x", nil)
	if _, err := rt.RoundTrip(req); err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	// The honored Retry-After (2s) must appear among the requested sleeps.
	found := false
	for _, d := range *slept {
		if d >= 2*time.Second {
			found = true
		}
	}
	if !found {
		t.Fatalf("Retry-After was not honored; sleeps = %v", *slept)
	}
}

func TestGovernorStats(t *testing.T) {
	t.Parallel()
	clk := &fakeClock{t: time.Unix(0, 0)}
	g := NewWithClock(Profile{Name: "quiet", RPS: 2, Burst: 4, MaxPerHost: 1}, clk.now, func(context.Context, time.Duration) error { return nil })
	_ = g.Pace(context.Background(), "a:1")
	_ = g.Pace(context.Background(), "a:1")
	_ = g.Pace(context.Background(), "b:2")
	profile, total, hosts := g.Stats()
	if profile != "quiet" || total != 3 || len(hosts) != 2 {
		t.Fatalf("Stats = %q,%d,%v", profile, total, hosts)
	}
}

func TestGlobalRoundTrip(t *testing.T) {
	// Not parallel: it mutates the process-wide governor.
	prev := Global()
	defer SetGlobal(prev)

	SetGlobal(nil)
	if Global() != nil {
		t.Fatal("SetGlobal(nil) must clear the global governor")
	}
	g := New(Profiles["quiet"])
	SetGlobal(g)
	if Global() != g {
		t.Fatal("SetGlobal did not publish the governor")
	}
	base := &countingTransport{}
	if got := WrapTransportGlobal(base); got == base {
		t.Fatal("WrapTransportGlobal should wrap once a governor is set")
	}
}
