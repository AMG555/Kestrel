package livebrowser

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"

	"kestrel/internal/traffic"
)

// TrafficSourceBrowser is the source label applied to metadata exported from a
// live browser session into the durable traffic log.
const TrafficSourceBrowser = "browser"

// NetworkTrafficStore is the minimal sink the browser export needs. It is
// satisfied by *database.TrafficStore and keeps this package independent of the
// database layer.
type NetworkTrafficStore interface {
	RecordBatch(ctx context.Context, exchanges []*traffic.Exchange) error
}

// NetworkExportResult reports what a bounded export actually did. Skipped
// counters make incomplete views explicit rather than silently dropping
// entries: pending requests have no response yet and non-http(s) URLs cannot be
// represented as HTTP exchanges.
type NetworkExportResult struct {
	SessionID      string   `json:"session_id"`
	Source         string   `json:"source"`
	Ingested       int      `json:"ingested"`
	SkippedPending int      `json:"skipped_pending"`
	SkippedScheme  int      `json:"skipped_scheme"`
	Matched        int      `json:"matched"`
	Truncated      bool     `json:"truncated"`
	LatestSequence int64    `json:"latest_sequence"`
	NextSequence   int64    `json:"next_sequence"`
	IDs            []string `json:"ids"`
}

// ExportNetworkToTraffic copies bounded captured browser request metadata into
// the traffic store with source "browser". It performs no network requests and
// never invents headers, bodies or request data: every stored exchange is a
// metadata-only observation (method, redacted URL, status, duration, failure
// text) validated through traffic.NormalizeIngest. Only completed or failed
// http/https entries are stored; pending and non-http(s) entries are counted as
// skipped. On any validation or store error nothing is written.
func ExportNetworkToTraffic(ctx context.Context, s *Session, q NetworkQuery, store NetworkTrafficStore, now time.Time) (*NetworkExportResult, error) {
	if s == nil || !s.NetworkEnabled() {
		return nil, fmt.Errorf("browser network capture is disabled (set browser.network_capture: true)")
	}
	if store == nil {
		return nil, fmt.Errorf("traffic store is unavailable")
	}
	if q.Limit <= 0 || q.Limit > traffic.MaxIngestBatch {
		q.Limit = traffic.MaxIngestBatch
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	snap := s.NetworkRequests(q)
	result := &NetworkExportResult{
		SessionID:      s.ID,
		Source:         TrafficSourceBrowser,
		Matched:        len(snap.Entries),
		Truncated:      snap.Truncated,
		LatestSequence: snap.LatestSequence,
		NextSequence:   snap.NextSequence,
		IDs:            []string{},
	}
	ingest := make([]traffic.IngestExchange, 0, len(snap.Entries))
	for _, e := range snap.Entries {
		if e.State == NetworkStatePending {
			result.SkippedPending++
			continue
		}
		parsed, err := url.Parse(e.URL)
		if err != nil {
			result.SkippedScheme++
			continue
		}
		scheme := strings.ToLower(parsed.Scheme)
		if scheme != "http" && scheme != "https" {
			result.SkippedScheme++
			continue
		}
		createdAt := e.StartedAt
		if createdAt.IsZero() {
			createdAt = now
		}
		ingest = append(ingest, traffic.IngestExchange{
			Method:     e.Method,
			URL:        e.URL,
			Status:     e.Status,
			DurationMS: e.DurationMS,
			Error:      e.ErrorText,
			CreatedAt:  createdAt.UTC().Format(time.RFC3339Nano),
		})
	}
	if len(ingest) == 0 {
		return result, nil
	}
	source, exchanges, err := traffic.NormalizeIngest(traffic.IngestRequest{
		Source:    TrafficSourceBrowser,
		Exchanges: ingest,
	}, now.UTC())
	if err != nil {
		return nil, fmt.Errorf("normalize browser traffic export: %w", err)
	}
	if err := store.RecordBatch(ctx, exchanges); err != nil {
		return nil, fmt.Errorf("store browser traffic export: %w", err)
	}
	result.Source = source
	result.Ingested = len(exchanges)
	result.IDs = make([]string, 0, len(exchanges))
	for _, ex := range exchanges {
		result.IDs = append(result.IDs, ex.ID)
	}
	return result, nil
}
