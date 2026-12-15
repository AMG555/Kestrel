package traffic

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
)

// Defaults bound the store and each captured body when the caller does not
// choose. A bounded body keeps a single large response from filling the store;
// the true size is still recorded so a reader knows it was truncated.
const (
	DefaultMaxExchanges = 5000
	DefaultMaxBodyBytes = 64 * 1024
)

// Options configures a Recorder.
type Options struct {
	// MaxBodyBytes bounds each captured body; <= 0 uses DefaultMaxBodyBytes.
	MaxBodyBytes int
	// IncludeHosts, when non-empty, restricts capture to these hosts (exact or
	// dot-suffix match). Empty captures every non-excluded host.
	IncludeHosts []string
	// ExcludeHosts are never captured. The recorder also honors this list for
	// hosts that carry credentials or model prompts, so enabling the log does
	// not capture them.
	ExcludeHosts []string
	// Source labels every exchange this recorder produces (a component name).
	Source string
	// Now is the clock, injectable for tests. Nil uses time.Now.
	Now func() time.Time
}

// Recorder is an opt-in http.RoundTripper that writes the requests and responses
// it forwards into a Store. A nil *Recorder is disabled and every method is a
// no-op, so a caller can wrap a transport unconditionally.
type Recorder struct {
	store   Store
	maxBody int
	include []string
	exclude []string
	source  string
	now     func() time.Time

	recorded int64
	dropped  int64
}

// NewRecorder returns a recorder writing to store. A nil store yields a disabled
// recorder.
func NewRecorder(store Store, opts Options) *Recorder {
	r := &Recorder{
		store:   store,
		maxBody: opts.MaxBodyBytes,
		include: normalizeHosts(opts.IncludeHosts),
		exclude: normalizeHosts(opts.ExcludeHosts),
		source:  strings.TrimSpace(opts.Source),
		now:     opts.Now,
	}
	if r.maxBody <= 0 {
		r.maxBody = DefaultMaxBodyBytes
	}
	if r.now == nil {
		r.now = time.Now
	}
	return r
}

// Enabled reports whether the recorder captures anything.
func (r *Recorder) Enabled() bool { return r != nil && r.store != nil }

// MaxBodyBytes is the per-body capture bound.
func (r *Recorder) MaxBodyBytes() int {
	if r == nil || r.maxBody <= 0 {
		return DefaultMaxBodyBytes
	}
	return r.maxBody
}

// Stats returns the number of exchanges recorded and the number dropped after a
// store error. A drop never fails the request it describes.
func (r *Recorder) Stats() (recorded, dropped int64) {
	if r == nil {
		return 0, 0
	}
	return atomic.LoadInt64(&r.recorded), atomic.LoadInt64(&r.dropped)
}

// Wrap installs the recorder on base. A disabled recorder returns base
// unchanged, so this is a strict passthrough until an operator opts in.
func (r *Recorder) Wrap(base http.RoundTripper) http.RoundTripper {
	if !r.Enabled() {
		return base
	}
	if base == nil {
		base = http.DefaultTransport
	}
	return &recordingTransport{base: base, rec: r}
}

// shouldCapture reports whether a host is in scope for capture.
func (r *Recorder) shouldCapture(host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return false
	}
	if len(r.include) > 0 && !hostMatchesAny(host, r.include) {
		return false
	}
	if hostMatchesAny(host, r.exclude) {
		return false
	}
	return true
}

type recordingTransport struct {
	base http.RoundTripper
	rec  *Recorder
}

func (t *recordingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil || !t.rec.shouldCapture(req.URL.Hostname()) {
		return t.base.RoundTrip(req)
	}

	reqBody, reqErr := drain(req.Body)
	if reqErr != nil {
		// The request body could not be buffered, so it cannot be both captured
		// and forwarded. Forward it untouched rather than break the request.
		return t.base.RoundTrip(req)
	}
	if req.Body != nil {
		req.Body = io.NopCloser(bytes.NewReader(reqBody))
	}

	start := t.rec.now()
	resp, err := t.base.RoundTrip(req)
	duration := t.rec.now().Sub(start)

	ex := &Exchange{
		ID:             uuid.NewString(),
		CreatedAt:      start,
		Method:         req.Method,
		URL:            RedactURL(req.URL.String()),
		Host:           req.URL.Hostname(),
		Scheme:         req.URL.Scheme,
		DurationMS:     duration.Milliseconds(),
		RequestHeaders: RedactHeaders(req.Header),
		Source:         t.rec.source,
	}
	ex.RequestBody, ex.RequestBodySize = clip(string(reqBody), t.rec.MaxBodyBytes())
	ex.RequestBodySHA = BodySHA256(ex.RequestBody)

	if err != nil {
		ex.Error = err.Error()
		t.rec.persist(ex)
		return resp, err
	}

	respBody, respErr := drain(resp.Body)
	_ = resp.Body.Close()
	if respErr != nil {
		ex.Error = respErr.Error()
		ex.Status = resp.StatusCode
		ex.ResponseHeaders = RedactHeaders(resp.Header)
		t.rec.persist(ex)
		return resp, respErr
	}
	resp.Body = io.NopCloser(bytes.NewReader(respBody))

	ex.Status = resp.StatusCode
	ex.ResponseHeaders = RedactHeaders(resp.Header)
	ex.ResponseBody, ex.ResponseBodySize = clip(string(respBody), t.rec.MaxBodyBytes())
	ex.ResponseBodySHA = BodySHA256(ex.ResponseBody)
	t.rec.persist(ex)
	return resp, nil
}

// persist writes one exchange, counting a store failure as a drop rather than
// propagating it: a full or unavailable store must never fail the request the
// recording describes.
func (r *Recorder) persist(e *Exchange) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := r.store.Record(ctx, e); err != nil {
		atomic.AddInt64(&r.dropped, 1)
		return
	}
	atomic.AddInt64(&r.recorded, 1)
}

// drain reads a body to EOF and closes it, returning the bytes. A nil body
// yields nil.
func drain(rc io.ReadCloser) ([]byte, error) {
	if rc == nil {
		return nil, nil
	}
	defer func() { _ = rc.Close() }()
	return io.ReadAll(rc)
}

// clip returns the first limit bytes of s and the true byte length of s.
func clip(s string, limit int) (clipped string, size int64) {
	if len(s) <= limit {
		return s, int64(len(s))
	}
	return s[:limit], int64(len(s))
}

// normalizeHosts lower-cases and trims a host list, dropping empties.
func normalizeHosts(hosts []string) []string {
	out := make([]string, 0, len(hosts))
	for _, h := range hosts {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
			out = append(out, h)
		}
	}
	return out
}

// hostMatchesAny reports whether host equals an entry or is a subdomain of it,
// so "example.com" matches "api.example.com" but not "notexample.com".
func hostMatchesAny(host string, patterns []string) bool {
	for _, p := range patterns {
		if host == p || strings.HasSuffix(host, "."+p) {
			return true
		}
	}
	return false
}
