// Package llmrec records model HTTP traffic to disk and replays it later. It
// exists so a model-dependent test can run deterministically and offline — the
// flakiest, most expensive dependency in the suite — and so a failure seen in
// production can be reproduced byte-for-byte without touching a provider.
//
// It is an opt-in http.RoundTripper: with no environment configured the wrapper
// is never installed and nothing changes. In record mode every request is
// forwarded to the real transport and the response is written to a cassette; in
// replay mode the transport is never called and a missing cassette is a hard
// error (fail-closed), so a test can never silently pass against an unexpected
// live call. Secrets are never stored: only the cassette body and the
// content-type are kept, and the cache key excludes volatile headers.
package llmrec

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
)

// Environment variables that turn the recorder on.
const (
	// EnvRecord is a directory to write cassettes into. Recording always
	// forwards to the real transport.
	EnvRecord = "KESTREL_LLM_RECORD"
	// EnvReplay is a directory to read cassettes from. When set, no network
	// call is made and a missing cassette is an error.
	EnvReplay = "KESTREL_LLM_REPLAY"
)

// cassette is the on-disk record of one request/response pair.
type cassette struct {
	Key     string            `json:"key"`
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Status  int               `json:"status"`
	Header  map[string]string `json:"header,omitempty"`
	BodyB64 string            `json:"body_b64"`
}

// Recorder is a RoundTripper that records to or replays from a directory. A nil
// *Recorder is disabled and every method is a no-op.
type Recorder struct {
	recordDir string
	replayDir string

	mu       sync.Mutex
	recorded int64
	replayed int64
	misses   int64
	degraded int64 // recordings skipped after a disk error
}

// New returns a recorder with explicit directories. Either may be empty; when
// both are empty the recorder is disabled.
func New(recordDir, replayDir string) *Recorder {
	return &Recorder{
		recordDir: strings.TrimSpace(recordDir),
		replayDir: strings.TrimSpace(replayDir),
	}
}

// FromEnv builds a recorder from the process environment. It returns nil when
// neither mode is configured, so callers can install it unconditionally.
func FromEnv() *Recorder {
	record := strings.TrimSpace(os.Getenv(EnvRecord))
	replay := strings.TrimSpace(os.Getenv(EnvReplay))
	if record == "" && replay == "" {
		return nil
	}
	return &Recorder{recordDir: record, replayDir: replay}
}

// Enabled reports whether the recorder does anything.
func (r *Recorder) Enabled() bool {
	return r != nil && (r.recordDir != "" || r.replayDir != "")
}

// Replaying reports whether requests are served from cassettes.
func (r *Recorder) Replaying() bool { return r != nil && r.replayDir != "" }

// Recording reports whether responses are written to cassettes.
func (r *Recorder) Recording() bool { return r != nil && r.recordDir != "" }

// Stats returns (recorded, replayed, misses, degraded). A miss is a replay
// lookup that found no cassette; a degraded recording is one the recorder could
// not persist (the request still succeeded).
func (r *Recorder) Stats() (recorded, replayed, misses, degraded int64) {
	if r == nil {
		return 0, 0, 0, 0
	}
	return atomic.LoadInt64(&r.recorded), atomic.LoadInt64(&r.replayed),
		atomic.LoadInt64(&r.misses), atomic.LoadInt64(&r.degraded)
}

// WrapTransport installs r on base. A disabled recorder returns base unchanged,
// so this is a strict passthrough when no environment is configured.
func WrapTransport(base http.RoundTripper, r *Recorder) http.RoundTripper {
	if !r.Enabled() {
		return base
	}
	if base == nil {
		base = http.DefaultTransport
	}
	return &recordingTransport{base: base, rec: r}
}

// WrapHTTPClient clones c and installs a recorder from the environment on its
// transport. When no recorder is configured it returns c unchanged, so a caller
// can wrap unconditionally.
func WrapHTTPClient(c *http.Client) *http.Client {
	rec := FromEnv()
	if !rec.Enabled() || c == nil {
		return c
	}
	cloned := *c
	cloned.Transport = WrapTransport(c.Transport, rec)
	return &cloned
}

// EnabledFromEnv reports whether recording or replay is configured.
func EnabledFromEnv() bool { return FromEnv().Enabled() }

type recordingTransport struct {
	base http.RoundTripper
	rec  *Recorder
}

func (t *recordingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// Read the request body once so it can be both hashed and re-sent.
	reqBody, err := readAndReset(req)
	if err != nil {
		return nil, err
	}
	key := requestKey(req.Method, req.URL.String(), reqBody)

	if t.rec.Replaying() {
		return t.replay(req, key)
	}
	return t.record(req, key, reqBody)
}

func (t *recordingTransport) replay(req *http.Request, key string) (*http.Response, error) {
	path := filepath.Join(t.rec.replayDir, key+".json")
	raw, err := os.ReadFile(path)
	if err != nil {
		atomic.AddInt64(&t.rec.misses, 1)
		return nil, fmt.Errorf("llmrec: no cassette for %s %s (key %s): %w", req.Method, req.URL.Redacted(), key, err)
	}
	var c cassette
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, fmt.Errorf("llmrec: corrupt cassette %s: %w", path, err)
	}
	body, err := base64.StdEncoding.DecodeString(c.BodyB64)
	if err != nil {
		return nil, fmt.Errorf("llmrec: cassette body %s is not base64: %w", path, err)
	}
	atomic.AddInt64(&t.rec.replayed, 1)
	return &http.Response{
		StatusCode:    c.Status,
		Status:        fmt.Sprintf("%d %s", c.Status, http.StatusText(c.Status)),
		Header:        headerFromCassette(c.Header),
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)),
		Request:       req,
	}, nil
}

func (t *recordingTransport) record(req *http.Request, key string, reqBody []byte) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	// Buffer the body so it can be persisted and still returned to the caller.
	body, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if readErr != nil {
		return nil, readErr
	}
	_ = reqBody
	atomic.AddInt64(&t.rec.recorded, 1)

	c := cassette{
		Key:     key,
		Method:  req.Method,
		URL:     req.URL.Redacted(),
		Status:  resp.StatusCode,
		Header:  headerToCassette(resp.Header),
		BodyB64: base64.StdEncoding.EncodeToString(body),
	}
	if err := t.rec.write(key, c); err != nil {
		atomic.AddInt64(&t.rec.degraded, 1)
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	return resp, nil
}

func (r *Recorder) write(key string, c cassette) error {
	if r.recordDir == "" {
		return nil
	}
	if err := os.MkdirAll(r.recordDir, 0o755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	// Write atomically so a killed process never leaves a half cassette that a
	// later replay would read as corrupt.
	tmp := filepath.Join(r.recordDir, key+".json.tmp")
	final := filepath.Join(r.recordDir, key+".json")
	if err := os.WriteFile(tmp, raw, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, final)
}

// readAndReset fully reads req.Body (if any) and replaces it with a fresh
// reader, so the same bytes can be hashed and then sent.
func readAndReset(req *http.Request) ([]byte, error) {
	if req.Body == nil {
		return nil, nil
	}
	body, err := io.ReadAll(req.Body)
	_ = req.Body.Close()
	if err != nil {
		return nil, err
	}
	req.Body = io.NopCloser(bytes.NewReader(body))
	return body, nil
}

// requestKey is the stable cache key: method, URL and body. Volatile headers
// (Authorization, request ids, dates) are deliberately excluded so a replay is
// not defeated by a rotated credential or clock.
func requestKey(method, url string, body []byte) string {
	h := sha256.New()
	h.Write([]byte(strings.ToUpper(strings.TrimSpace(method))))
	h.Write([]byte{'\n'})
	h.Write([]byte(url))
	h.Write([]byte{'\n'})
	h.Write(body)
	return hex.EncodeToString(h.Sum(nil))
}

// cassetteHeaders are the response headers worth replaying (the ones a client
// branches on). Everything else is dropped so no secret is persisted.
var cassetteHeaders = []string{"Content-Type", "Retry-After", "X-Request-Id"}

func headerToCassette(h http.Header) map[string]string {
	if len(h) == 0 {
		return nil
	}
	out := map[string]string{}
	for _, name := range cassetteHeaders {
		if v := h.Get(name); v != "" {
			out[name] = v
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func headerFromCassette(m map[string]string) http.Header {
	h := http.Header{}
	for k, v := range m {
		h.Set(k, v)
	}
	return h
}
