package traffic

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
)

// replayTimeout bounds a replayed request so a hung target cannot pin a caller.
const replayTimeout = 30 * time.Second

// hopByHopHeaders are connection-specific headers that must not be forwarded on
// a replay.
var hopByHopHeaders = map[string]bool{
	"connection":          true,
	"keep-alive":          true,
	"proxy-authenticate":  true,
	"proxy-authorization": true,
	"te":                  true,
	"trailer":             true,
	"transfer-encoding":   true,
	"upgrade":             true,
	"content-length":      true,
	"host":                true,
}

// Replay re-issues a recorded request through the guarded base transport and
// returns the exchange it produced, with ReplayedFrom set to the original id.
// The new exchange is persisted to store when store is non-nil. A client is
// supplied for tests; nil uses the process base transport (so a replay is not
// captured as a second live exchange by the global recorder).
//
// A stored request body is bounded, so a replay of a truncated request sends
// only the captured prefix; that is recorded honestly by the new exchange's
// size, it is not hidden.
func Replay(ctx context.Context, store Store, e *Exchange, client *http.Client, source string) (*Exchange, error) {
	if e == nil {
		return nil, fmt.Errorf("exchange is nil")
	}
	method := strings.TrimSpace(e.Method)
	if method == "" {
		return nil, fmt.Errorf("exchange has no method")
	}
	if strings.TrimSpace(e.URL) == "" {
		return nil, fmt.Errorf("exchange has no url")
	}

	var bodyReader io.Reader
	if e.RequestBody != "" {
		bodyReader = bytes.NewReader([]byte(e.RequestBody))
	}
	req, err := http.NewRequestWithContext(ctx, method, e.URL, bodyReader)
	if err != nil {
		return nil, fmt.Errorf("rebuild request: %w", err)
	}
	for name, values := range e.RequestHeaders {
		if hopByHopHeaders[strings.ToLower(name)] {
			continue
		}
		for _, v := range values {
			if v == Redacted {
				continue // do not re-send a masked credential
			}
			req.Header.Add(name, v)
		}
	}

	if client == nil {
		client = &http.Client{Timeout: replayTimeout, Transport: BaseTransport()}
	}

	start := time.Now()
	resp, err := client.Do(req)
	duration := time.Since(start).Milliseconds()

	replayed := &Exchange{
		ID:              uuid.NewString(),
		CreatedAt:       time.Now(),
		Method:          method,
		URL:             RedactURL(e.URL),
		Scheme:          req.URL.Scheme,
		Host:            req.URL.Hostname(),
		DurationMS:      duration,
		RequestHeaders:  RedactHeaders(req.Header),
		RequestBody:     e.RequestBody,
		RequestBodySize: int64(len(e.RequestBody)),
		Source:          source,
		ReplayedFrom:    e.ID,
	}
	replayed.RequestBodySHA = BodySHA256(replayed.RequestBody)
	if err != nil {
		replayed.Error = err.Error()
		persist(store, replayed)
		return replayed, err
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, readErr := io.ReadAll(resp.Body)
	replayed.Status = resp.StatusCode
	replayed.ResponseHeaders = RedactHeaders(resp.Header)
	replayed.ResponseBody, replayed.ResponseBodySize = clip(string(respBody), DefaultMaxBodyBytes)
	replayed.ResponseBodySHA = BodySHA256(replayed.ResponseBody)
	if readErr != nil {
		replayed.Error = readErr.Error()
	}
	persist(store, replayed)
	return replayed, readErr
}

func persist(store Store, e *Exchange) {
	if store == nil || e == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = store.Record(ctx, e)
}
