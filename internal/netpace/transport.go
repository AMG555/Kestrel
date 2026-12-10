package netpace

import (
	"io"
	"net/http"
	"sync/atomic"
	"time"
)

// global holds the process-wide governor new platform-owned requests resolve.
// A process that never calls SetGlobal gets a nil (disabled) governor.
var global atomic.Pointer[Governor]

// SetGlobal publishes the process-wide governor.
func SetGlobal(g *Governor) { global.Store(g) }

// Global returns the process-wide governor (possibly nil/disabled).
func Global() *Governor { return global.Load() }

// WrapTransportGlobal wraps base with the process-wide governor. When no
// governor is configured this returns base unchanged, so a caller can wire it
// unconditionally and get a strict passthrough until an operator opts in.
func WrapTransportGlobal(base http.RoundTripper) http.RoundTripper {
	return WrapTransport(base, Global())
}

// WrapTransport wraps base so every request is paced by g: an in-flight slot
// and a rate token per host, and a bounded retry of a bodiless GET/HEAD/OPTIONS
// after a 429/503 (honoring Retry-After). A disabled governor returns base
// unchanged, so this is a strict passthrough when no profile is configured.
func WrapTransport(base http.RoundTripper, g *Governor) http.RoundTripper {
	if g == nil || !g.Enabled() {
		return base
	}
	if base == nil {
		base = http.DefaultTransport
	}
	return &pacedTransport{base: base, g: g}
}

type pacedTransport struct {
	base http.RoundTripper
	g    *Governor
}

// bodiless reports whether a method has no request body, so a retry can safely
// re-send the same request object.
func bodiless(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	default:
		return false
	}
}

func (t *pacedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	host := CanonicalHost(req.URL.Host)
	canRetry := bodiless(req.Method)
	profile := t.g.Profile()

	for attempt := 0; ; attempt++ {
		release, err := t.g.Acquire(req.Context(), host)
		if err != nil {
			return nil, err
		}
		resp, err := t.base.RoundTrip(req)
		release()
		if err != nil {
			return nil, err
		}

		if resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode != http.StatusServiceUnavailable {
			if resp.StatusCode < 400 {
				t.g.NoteSuccess(host)
			}
			return resp, nil
		}

		retryAfter := RetryAfterDelay(resp.Header.Get("Retry-After"), time.Now())
		t.g.Backoff(host, retryAfter)

		if !canRetry || attempt >= profile.MaxRetries {
			return resp, nil
		}
		// Drain a bounded amount so the connection can be reused, then retry.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
		_ = resp.Body.Close()
	}
}
