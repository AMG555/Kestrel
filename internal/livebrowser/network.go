package livebrowser

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"kestrel/internal/traffic"
)

// Default bounds for a session's browser network capture. The feature is off by
// default (browser.network_capture); when it is on, only request metadata is
// kept, no bodies or headers are read, and old entries are evicted rather than
// growing without limit.
const (
	DefaultMaxNetworkEntries = 500
	maxNetworkListLimit      = 500
	defaultNetworkListLimit  = 100
	maxNetworkURLBytes       = 2048
	maxNetworkFieldBytes     = 256
)

// Network capture states, a closed vocabulary.
const (
	NetworkStatePending   = "pending"
	NetworkStateCompleted = "completed"
	NetworkStateFailed    = "failed"
)

// NetworkEntry is one observed browser request. It is metadata only: the URL
// has userinfo and sensitive query values redacted, and request/response
// headers, cookies, post data and bodies are deliberately never captured, so a
// session cannot become a credential dump.
type NetworkEntry struct {
	Sequence          int64     `json:"sequence"`
	StartedAt         time.Time `json:"started_at"`
	Method            string    `json:"method"`
	URL               string    `json:"url"`
	URLTruncated      bool      `json:"url_truncated,omitempty"`
	ResourceType      string    `json:"resource_type,omitempty"`
	DocumentURL       string    `json:"document_url,omitempty"`
	Initiator         string    `json:"initiator,omitempty"`
	InitiatorURL      string    `json:"initiator_url,omitempty"`
	Status            int       `json:"status,omitempty"`
	MimeType          string    `json:"mime_type,omitempty"`
	DurationMS        int64     `json:"duration_ms"`
	EncodedDataLength float64   `json:"encoded_data_length,omitempty"`
	State             string    `json:"state"`
	Redirected        bool      `json:"redirected,omitempty"`
	ErrorText         string    `json:"error_text,omitempty"`
}

// NetworkQuery filters a session's captured browser requests.
type NetworkQuery struct {
	ResourceType  string
	Method        string
	State         string
	URLContains   string
	SinceSequence int64
	Limit         int
}

// NetworkSnapshot is the bounded answer to a browser network query. Total and
// Dropped count entries ever observed and entries evicted by retention, so a
// reader can tell the view is incomplete rather than assuming it saw every
// request the page made.
type NetworkSnapshot struct {
	Enabled        bool           `json:"enabled"`
	Reason         string         `json:"reason,omitempty"`
	Total          int            `json:"total"`
	Retained       int            `json:"retained"`
	Dropped        int            `json:"dropped"`
	Count          int            `json:"count"`
	Truncated      bool           `json:"truncated"`
	LatestSequence int64          `json:"latest_sequence"`
	NextSequence   int64          `json:"next_sequence"`
	Entries        []NetworkEntry `json:"entries"`
}

// networkEntry keeps the CDP request id internally so later response and
// completion events can update the same row without exposing the protocol id.
type networkEntry struct {
	requestID string
	entry     NetworkEntry
}

type networkCapture struct {
	mu        sync.Mutex
	now       func() time.Time
	limit     int
	seq       int64
	total     int
	dropped   int
	entries   []*networkEntry
	byRequest map[string]*networkEntry
}

func newNetworkCapture(now func() time.Time) *networkCapture {
	if now == nil {
		now = time.Now
	}
	return &networkCapture{
		now:       now,
		limit:     DefaultMaxNetworkEntries,
		entries:   make([]*networkEntry, 0, 64),
		byRequest: make(map[string]*networkEntry),
	}
}

// add appends a new entry, evicting the oldest retained entry when the cap is
// reached. It returns the stored entry, or nil when requestID is empty.
func (c *networkCapture) add(requestID string, e NetworkEntry) *networkEntry {
	if c == nil || strings.TrimSpace(requestID) == "" {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.seq++
	e.Sequence = c.seq
	e.State = strings.ToLower(strings.TrimSpace(e.State))
	if e.State == "" {
		e.State = NetworkStatePending
	}
	e.Method = strings.ToUpper(strings.TrimSpace(e.Method))
	if e.Method == "" {
		e.Method = "GET"
	}
	e.URL, e.URLTruncated = boundRedactedURL(e.URL)
	e.DocumentURL = boundRedactedString(e.DocumentURL, maxNetworkURLBytes)
	e.InitiatorURL = boundRedactedString(e.InitiatorURL, maxNetworkURLBytes)
	e.Initiator = clipString(strings.ToLower(strings.TrimSpace(e.Initiator)), 32)
	e.ResourceType = clipString(strings.ToLower(strings.TrimSpace(e.ResourceType)), 32)
	if e.ResourceType == "" {
		e.ResourceType = "other"
	}
	e.MimeType = clipString(e.MimeType, 128)
	e.ErrorText = clipString(e.ErrorText, maxNetworkFieldBytes)
	rec := &networkEntry{requestID: requestID, entry: e}
	c.entries = append(c.entries, rec)
	c.byRequest[requestID] = rec
	c.total++
	if len(c.entries) > c.limit {
		evicted := c.entries[0]
		c.entries = c.entries[1:]
		c.dropped++
		if c.byRequest[evicted.requestID] == evicted {
			delete(c.byRequest, evicted.requestID)
		}
	}
	return rec
}

// latest returns the most recent entry for a request id. Callers hold c.mu.
func (c *networkCapture) latest(requestID string) *networkEntry {
	return c.byRequest[requestID]
}

func (c *networkCapture) updateStatus(requestID string, status int, mime string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if rec := c.latest(requestID); rec != nil {
		rec.entry.Status = status
		if mime != "" {
			rec.entry.MimeType = clipString(mime, 128)
		}
	}
}

func (c *networkCapture) finish(requestID string, encodedDataLength float64, failed bool, errorText string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	rec := c.latest(requestID)
	if rec == nil {
		return
	}
	now := c.now()
	if d := now.Sub(rec.entry.StartedAt).Milliseconds(); d > 0 {
		rec.entry.DurationMS = d
	}
	if encodedDataLength > 0 {
		rec.entry.EncodedDataLength = encodedDataLength
	}
	if failed {
		rec.entry.State = NetworkStateFailed
		rec.entry.ErrorText = clipString(errorText, maxNetworkFieldBytes)
	} else {
		rec.entry.State = NetworkStateCompleted
	}
}

func (c *networkCapture) markRedirected(requestID string, status int, mime string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	rec := c.latest(requestID)
	if rec == nil {
		return
	}
	rec.entry.Status = status
	if mime != "" {
		rec.entry.MimeType = clipString(mime, 128)
	}
	rec.entry.Redirected = true
	rec.entry.State = NetworkStateCompleted
	if d := c.now().Sub(rec.entry.StartedAt).Milliseconds(); d > 0 {
		rec.entry.DurationMS = d
	}
}

// snapshot returns a copy of the entries matching q, in observation order. With
// since_sequence it returns the first limit matches after that sequence so a
// poller can advance without gaps; without it the newest limit matches are
// returned. next_sequence is the sequence to pass on the next poll.
func (c *networkCapture) snapshot(q NetworkQuery) NetworkSnapshot {
	if c == nil {
		return NetworkSnapshot{Enabled: false, Reason: "browser network capture is disabled (set browser.network_capture: true)", Entries: []NetworkEntry{}}
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	limit := q.Limit
	if limit <= 0 {
		limit = defaultNetworkListLimit
	}
	if limit > maxNetworkListLimit {
		limit = maxNetworkListLimit
	}
	resourceType := strings.ToLower(strings.TrimSpace(q.ResourceType))
	method := strings.ToUpper(strings.TrimSpace(q.Method))
	state := strings.ToLower(strings.TrimSpace(q.State))
	needle := strings.ToLower(strings.TrimSpace(q.URLContains))

	matched := make([]NetworkEntry, 0)
	for _, rec := range c.entries {
		e := rec.entry
		if q.SinceSequence > 0 && e.Sequence <= q.SinceSequence {
			continue
		}
		if resourceType != "" && e.ResourceType != resourceType {
			continue
		}
		if method != "" && e.Method != method {
			continue
		}
		if state != "" && e.State != state {
			continue
		}
		if needle != "" && !strings.Contains(strings.ToLower(e.URL), needle) {
			continue
		}
		matched = append(matched, e)
	}
	truncated := false
	if len(matched) > limit {
		truncated = true
		if q.SinceSequence > 0 {
			matched = matched[:limit]
		} else {
			matched = matched[len(matched)-limit:]
		}
	}
	snap := NetworkSnapshot{
		Enabled:        true,
		Total:          c.total,
		Retained:       len(c.entries),
		Dropped:        c.dropped,
		Count:          len(matched),
		Truncated:      truncated,
		LatestSequence: c.seq,
		NextSequence:   c.seq,
		Entries:        matched,
	}
	if truncated && q.SinceSequence > 0 && len(matched) > 0 {
		snap.NextSequence = matched[len(matched)-1].Sequence
	}
	if len(snap.Entries) == 0 {
		snap.Entries = []NetworkEntry{}
	}
	return snap
}

// NetworkEnabled reports whether this session captures browser network
// metadata.
func (s *Session) NetworkEnabled() bool {
	return s != nil && s.network != nil
}

// NetworkRequests returns the session's bounded captured network metadata.
func (s *Session) NetworkRequests(q NetworkQuery) NetworkSnapshot {
	if s == nil || s.network == nil {
		return NetworkSnapshot{Enabled: false, Reason: "browser network capture is disabled (set browser.network_capture: true)", Entries: []NetworkEntry{}}
	}
	return s.network.snapshot(q)
}

// startNetworkCapture enables the DevTools Network domain when capture is on.
// With capture off it does nothing, so a default session issues no extra
// protocol command and retains nothing.
func (s *Session) startNetworkCapture(ctx context.Context) error {
	if s == nil || s.network == nil {
		return nil
	}
	if s.cdp == nil {
		return fmt.Errorf("enable network capture: no devtools connection")
	}
	if err := s.cdp.Call(ctx, "Network.enable", map[string]interface{}{
		// Bound what the browser keeps internally for DevTools clients as well;
		// this session reads no response bodies, only event metadata.
		"maxTotalBufferSize":    1 << 20,
		"maxResourceBufferSize": 256 << 10,
	}, nil); err != nil {
		return fmt.Errorf("enable network capture: %w", err)
	}
	return nil
}

func boundRedactedURL(raw string) (string, bool) {
	if raw == "" {
		return "", false
	}
	redacted := traffic.RedactURL(raw)
	if len(redacted) > maxNetworkURLBytes {
		return redacted[:maxNetworkURLBytes], true
	}
	return redacted, false
}

func boundRedactedString(raw string, limit int) string {
	if raw == "" {
		return ""
	}
	redacted := traffic.RedactURL(raw)
	if len(redacted) > limit {
		return redacted[:limit]
	}
	return redacted
}

func clipString(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	return s[:limit]
}

// CDP event payloads: only the fields needed for metadata are decoded, so large
// headers, post data and response bodies are never even materialized in memory.

type cdpRequestWillBeSent struct {
	RequestID string `json:"requestId"`
	Request   struct {
		URL    string `json:"url"`
		Method string `json:"method"`
	} `json:"request"`
	Type        string `json:"type"`
	DocumentURL string `json:"documentURL"`
	Initiator   struct {
		Type string `json:"type"`
		URL  string `json:"url"`
	} `json:"initiator"`
	RedirectResponse *struct {
		URL      string `json:"url"`
		Status   int    `json:"status"`
		MimeType string `json:"mimeType"`
	} `json:"redirectResponse"`
}

type cdpNetworkResponse struct {
	RequestID string `json:"requestId"`
	Response  struct {
		Status   int    `json:"status"`
		MimeType string `json:"mimeType"`
	} `json:"response"`
}

type cdpLoadingFinished struct {
	RequestID         string  `json:"requestId"`
	EncodedDataLength float64 `json:"encodedDataLength"`
	ShouldReportCorb  bool    `json:"shouldReportCorbBlocking"`
}

type cdpLoadingFailed struct {
	RequestID string `json:"requestId"`
	ErrorText string `json:"errorText"`
	Canceled  bool   `json:"canceled"`
}

type cdpWebSocketCreated struct {
	RequestID string `json:"requestId"`
	URL       string `json:"url"`
	Initiator struct {
		Type string `json:"type"`
		URL  string `json:"url"`
	} `json:"initiator"`
}

// onCDPEvent translates DevTools network events into bounded metadata entries
// and routes Fetch.requestPaused events into the request scope check. It runs
// on the CDP read loop, so it only takes capture locks or spawns a goroutine
// and never sends another protocol command inline.
func (s *Session) onCDPEvent(method string, params json.RawMessage) {
	if s == nil {
		return
	}
	if method == "Fetch.requestPaused" {
		s.onFetchRequestPaused(params)
		return
	}
	if s.network == nil {
		return
	}
	now := s.network.now
	switch method {
	case "Network.requestWillBeSent":
		var ev cdpRequestWillBeSent
		if err := json.Unmarshal(params, &ev); err != nil || ev.RequestID == "" {
			return
		}
		if ev.RedirectResponse != nil {
			s.network.markRedirected(ev.RequestID, ev.RedirectResponse.Status, ev.RedirectResponse.MimeType)
		}
		s.network.add(ev.RequestID, NetworkEntry{
			StartedAt:    now(),
			Method:       ev.Request.Method,
			URL:          ev.Request.URL,
			ResourceType: ev.Type,
			DocumentURL:  ev.DocumentURL,
			Initiator:    ev.Initiator.Type,
			InitiatorURL: ev.Initiator.URL,
			State:        NetworkStatePending,
		})
	case "Network.responseReceived":
		var ev cdpNetworkResponse
		if err := json.Unmarshal(params, &ev); err != nil || ev.RequestID == "" {
			return
		}
		s.network.updateStatus(ev.RequestID, ev.Response.Status, ev.Response.MimeType)
	case "Network.loadingFinished":
		var ev cdpLoadingFinished
		if err := json.Unmarshal(params, &ev); err != nil || ev.RequestID == "" {
			return
		}
		s.network.finish(ev.RequestID, ev.EncodedDataLength, false, "")
	case "Network.loadingFailed":
		var ev cdpLoadingFailed
		if err := json.Unmarshal(params, &ev); err != nil || ev.RequestID == "" {
			return
		}
		errText := ev.ErrorText
		if errText == "" && ev.Canceled {
			errText = "canceled"
		}
		s.network.finish(ev.RequestID, 0, true, errText)
	case "Network.webSocketCreated":
		var ev cdpWebSocketCreated
		if err := json.Unmarshal(params, &ev); err != nil || ev.RequestID == "" {
			return
		}
		s.network.add(ev.RequestID, NetworkEntry{
			StartedAt:    now(),
			Method:       "GET",
			URL:          ev.URL,
			ResourceType: "websocket",
			Initiator:    ev.Initiator.Type,
			InitiatorURL: ev.Initiator.URL,
			State:        NetworkStatePending,
		})
	case "Network.webSocketHandshakeResponseReceived":
		var ev cdpNetworkResponse
		if err := json.Unmarshal(params, &ev); err != nil || ev.RequestID == "" {
			return
		}
		if ev.Response.Status == 0 {
			ev.Response.Status = 101
		}
		s.network.updateStatus(ev.RequestID, ev.Response.Status, ev.Response.MimeType)
		s.network.finish(ev.RequestID, 0, false, "")
	}
}
