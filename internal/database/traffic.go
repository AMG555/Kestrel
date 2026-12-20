package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"kestrel/internal/traffic"
)

// DefaultTrafficMaxExchanges bounds the durable traffic store when the caller
// does not choose a cap.
const DefaultTrafficMaxExchanges = 5000

// TrafficStore is the durable traffic.Store backed by the platform database. It
// applies a bounded retention on every write: exchanges beyond the cap are
// dropped oldest-first, so the log cannot grow without limit.
type TrafficStore struct {
	db  *DB
	max int
}

// NewTrafficStore returns a durable traffic store. A max <= 0 uses the default
// cap.
func NewTrafficStore(db *DB, max int) *TrafficStore {
	if max <= 0 {
		max = DefaultTrafficMaxExchanges
	}
	return &TrafficStore{db: db, max: max}
}

// Record implements traffic.Store, stamping an id and time when absent and then
// trimming the store to its cap.
func (s *TrafficStore) Record(ctx context.Context, e *traffic.Exchange) error {
	if e == nil {
		return nil
	}
	return s.RecordBatch(ctx, []*traffic.Exchange{e})
}

// RecordBatch writes a set of exchanges atomically and trims the store once. It
// is used by the authenticated ingest path so a batch is either accepted in
// full or leaves the store unchanged.
func (s *TrafficStore) RecordBatch(ctx context.Context, exchanges []*traffic.Exchange) error {
	if len(exchanges) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin traffic batch failed: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	now := time.Now().UTC()
	for _, e := range exchanges {
		if e == nil {
			continue
		}
		if strings.TrimSpace(e.ID) == "" {
			return fmt.Errorf("traffic exchange requires an id")
		}
		if e.CreatedAt.IsZero() {
			e.CreatedAt = now
		}
		reqHeaders, err := encodeHeader(e.RequestHeaders)
		if err != nil {
			return fmt.Errorf("encode request headers: %w", err)
		}
		respHeaders, err := encodeHeader(e.ResponseHeaders)
		if err != nil {
			return fmt.Errorf("encode response headers: %w", err)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO traffic_exchanges (id, created_at, method, url, host, scheme, status, duration_ms,
				request_headers, response_headers, request_body, request_body_sha256, request_body_size,
				response_body, response_body_sha256, response_body_size, error, source, replayed_from)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			e.ID, e.CreatedAt, e.Method, e.URL, e.Host, e.Scheme, e.Status, e.DurationMS,
			reqHeaders, respHeaders, e.RequestBody, e.RequestBodySHA, e.RequestBodySize,
			e.ResponseBody, e.ResponseBodySHA, e.ResponseBodySize, e.Error, e.Source, e.ReplayedFrom,
		); err != nil {
			return fmt.Errorf("save traffic exchange failed: %w", err)
		}
	}
	if s.max > 0 {
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM traffic_exchanges WHERE id IN (
				SELECT id FROM traffic_exchanges ORDER BY created_at DESC, id DESC LIMIT -1 OFFSET ?
			)`, s.max); err != nil {
			return fmt.Errorf("trim traffic exchanges failed: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit traffic batch failed: %w", err)
	}
	return nil
}

// Get implements traffic.Store.
func (s *TrafficStore) Get(ctx context.Context, id string) (*traffic.Exchange, bool, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, false, nil
	}
	row := s.db.QueryRowContext(ctx, trafficSelectColumns+` WHERE id = ?`, id)
	e, err := scanTrafficExchange(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("read traffic exchange failed: %w", err)
	}
	return e, true, nil
}

// List implements traffic.Store, newest first.
func (s *TrafficStore) List(ctx context.Context, f traffic.Filter) ([]*traffic.Exchange, error) {
	query := trafficSelectColumns
	args := []interface{}{}
	where := []string{}
	if h := strings.TrimSpace(f.Host); h != "" {
		where = append(where, "host = ?")
		args = append(args, h)
	}
	if m := strings.TrimSpace(f.Method); m != "" {
		where = append(where, "UPPER(method) = ?")
		args = append(args, strings.ToUpper(m))
	}
	if f.Status != 0 {
		where = append(where, "status = ?")
		args = append(args, f.Status)
	}
	if src := strings.TrimSpace(f.Source); src != "" {
		where = append(where, "source = ?")
		args = append(args, src)
	}
	if !f.Since.IsZero() {
		where = append(where, "created_at >= ?")
		args = append(args, f.Since)
	}
	if u := strings.TrimSpace(f.URLContains); u != "" {
		where = append(where, "url LIKE ? ESCAPE '\\'")
		args = append(args, "%"+escapeLike(u)+"%")
	}
	if b := strings.TrimSpace(f.BodyContains); b != "" {
		where = append(where, "(request_body LIKE ? ESCAPE '\\' OR response_body LIKE ? ESCAPE '\\')")
		pat := "%" + escapeLike(b) + "%"
		args = append(args, pat, pat)
	}
	if len(where) > 0 {
		query += " WHERE " + strings.Join(where, " AND ")
	}
	query += " ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?"
	limit := f.Limit
	if limit <= 0 {
		limit = 200
	}
	if limit > 1000 {
		limit = 1000
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}
	args = append(args, limit, offset)

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list traffic exchanges failed: %w", err)
	}
	defer rows.Close()

	out := make([]*traffic.Exchange, 0)
	for rows.Next() {
		e, err := scanTrafficExchange(rows)
		if err != nil {
			return nil, fmt.Errorf("scan traffic exchange failed: %w", err)
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate traffic exchanges failed: %w", err)
	}
	return out, nil
}

// Delete implements traffic.Store.
func (s *TrafficStore) Delete(ctx context.Context, id string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM traffic_exchanges WHERE id = ?`, strings.TrimSpace(id))
	if err != nil {
		return false, fmt.Errorf("delete traffic exchange failed: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// Clear implements traffic.Store, returning how many exchanges were removed.
func (s *TrafficStore) Clear(ctx context.Context) (int, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM traffic_exchanges`)
	if err != nil {
		return 0, fmt.Errorf("clear traffic exchanges failed: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	return int(n), nil
}

// Count implements traffic.Store.
func (s *TrafficStore) Count(ctx context.Context) (int, error) {
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM traffic_exchanges`).Scan(&n); err != nil {
		return 0, fmt.Errorf("count traffic exchanges failed: %w", err)
	}
	return n, nil
}

const trafficSelectColumns = `SELECT id, created_at, method, url, host, scheme, status, duration_ms,
	request_headers, response_headers, request_body, request_body_sha256, request_body_size,
	response_body, response_body_sha256, response_body_size, error, source, replayed_from
	FROM traffic_exchanges`

// rowScanner is the subset of *sql.Row and *sql.Rows this file scans through.
type rowScanner interface {
	Scan(dest ...interface{}) error
}

func scanTrafficExchange(row rowScanner) (*traffic.Exchange, error) {
	var (
		e           traffic.Exchange
		reqHeaders  string
		respHeaders string
	)
	if err := row.Scan(&e.ID, &e.CreatedAt, &e.Method, &e.URL, &e.Host, &e.Scheme, &e.Status, &e.DurationMS,
		&reqHeaders, &respHeaders, &e.RequestBody, &e.RequestBodySHA, &e.RequestBodySize,
		&e.ResponseBody, &e.ResponseBodySHA, &e.ResponseBodySize, &e.Error, &e.Source, &e.ReplayedFrom); err != nil {
		return nil, err
	}
	e.RequestHeaders = decodeHeader(reqHeaders)
	e.ResponseHeaders = decodeHeader(respHeaders)
	return &e, nil
}

func encodeHeader(h http.Header) (string, error) {
	if len(h) == 0 {
		return "", nil
	}
	raw, err := json.Marshal(h)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func decodeHeader(raw string) http.Header {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var h http.Header
	if err := json.Unmarshal([]byte(raw), &h); err != nil {
		return nil
	}
	return h
}

// escapeLike escapes LIKE wildcards so a filter value matches literally.
func escapeLike(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, "%", `\%`)
	s = strings.ReplaceAll(s, "_", `\_`)
	return s
}
