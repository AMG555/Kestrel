package database

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"kestrel/internal/steering"

	"github.com/google/uuid"
)

const steeringDirectiveColumns = `id, conversation_id, project_id, kind, target, directive_text, actor, status, created_at, delivered_at`

// EnqueueSteeringDirective persists an operator steering directive, stamping an
// id, a pending status and a creation time when absent. It normalizes and
// validates the directive first, so the queue cannot hold an unknown intent.
func (db *DB) EnqueueSteeringDirective(d *steering.Directive) (*steering.Directive, error) {
	if d == nil {
		return nil, fmt.Errorf("directive is nil")
	}
	if err := d.Normalize(); err != nil {
		return nil, err
	}
	if d.ID == "" {
		d.ID = uuid.NewString()
	}
	d.Status = steering.StatusPending
	if d.CreatedAt.IsZero() {
		d.CreatedAt = time.Now().UTC()
	}

	if _, err := db.Exec(
		`INSERT INTO steering_directives (`+steeringDirectiveColumns+`)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		d.ID, d.ConversationID, d.ProjectID, string(d.Kind), d.Target, d.Text,
		d.Actor, string(d.Status), d.CreatedAt, nil,
	); err != nil {
		return nil, fmt.Errorf("enqueue steering directive failed: %w", err)
	}
	return d, nil
}

// ListSteeringDirectives returns a conversation's directives, oldest first. Only
// pending directives are returned unless includeDelivered is set, and the
// listing never changes a directive's status.
func (db *DB) ListSteeringDirectives(conversationID string, includeDelivered bool, limit int) ([]*steering.Directive, error) {
	conv := strings.TrimSpace(conversationID)
	if conv == "" {
		return nil, fmt.Errorf("conversation id is required")
	}
	limit = clampSteeringLimit(limit)
	query := `SELECT ` + steeringDirectiveColumns + ` FROM steering_directives WHERE conversation_id = ?`
	args := []interface{}{conv}
	if includeDelivered {
		query += ` AND status IN (?, ?)`
		args = append(args, string(steering.StatusPending), string(steering.StatusDelivered))
	} else {
		query += ` AND status = ?`
		args = append(args, string(steering.StatusPending))
	}
	query += ` ORDER BY created_at ASC, id ASC LIMIT ?`
	args = append(args, limit)

	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("list steering directives failed: %w", err)
	}
	defer rows.Close()

	out := make([]*steering.Directive, 0)
	for rows.Next() {
		d, err := scanSteeringDirective(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate steering directives failed: %w", err)
	}
	return out, nil
}

// ClaimPendingSteeringDirectives returns a conversation's pending directives and
// marks them delivered in one transaction, so an agent that drains the queue
// twice does not apply the same instruction twice.
func (db *DB) ClaimPendingSteeringDirectives(conversationID string, limit int) ([]*steering.Directive, error) {
	conv := strings.TrimSpace(conversationID)
	if conv == "" {
		return nil, fmt.Errorf("conversation id is required")
	}
	limit = clampSteeringLimit(limit)

	tx, err := db.Begin()
	if err != nil {
		return nil, fmt.Errorf("claim steering directives failed: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	rows, err := tx.Query(
		`SELECT `+steeringDirectiveColumns+` FROM steering_directives
		 WHERE conversation_id = ? AND status = ?
		 ORDER BY created_at ASC, id ASC LIMIT ?`,
		conv, string(steering.StatusPending), limit,
	)
	if err != nil {
		return nil, fmt.Errorf("claim steering directives failed: %w", err)
	}
	claimed := make([]*steering.Directive, 0)
	for rows.Next() {
		d, err := scanSteeringDirective(rows.Scan)
		if err != nil {
			rows.Close()
			return nil, err
		}
		claimed = append(claimed, d)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, fmt.Errorf("iterate steering directives failed: %w", err)
	}
	rows.Close()

	now := time.Now().UTC()
	for _, d := range claimed {
		if _, err := tx.Exec(`UPDATE steering_directives SET status = ?, delivered_at = ? WHERE id = ?`,
			string(steering.StatusDelivered), now, d.ID); err != nil {
			return nil, fmt.Errorf("mark steering directive delivered failed: %w", err)
		}
		d.Status = steering.StatusDelivered
		d.DeliveredAt = now
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("claim steering directives failed: %w", err)
	}
	return claimed, nil
}

// DeleteSteeringDirectives removes every directive of a conversation and reports
// how many rows were removed.
func (db *DB) DeleteSteeringDirectives(conversationID string) (int64, error) {
	conv := strings.TrimSpace(conversationID)
	if conv == "" {
		return 0, fmt.Errorf("conversation id is required")
	}
	res, err := db.Exec(`DELETE FROM steering_directives WHERE conversation_id = ?`, conv)
	if err != nil {
		return 0, fmt.Errorf("delete steering directives failed: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("delete steering directives failed: %w", err)
	}
	return n, nil
}

// scanSteeringDirective reads one directive row through the given Scan function.
func scanSteeringDirective(scan func(...interface{}) error) (*steering.Directive, error) {
	var d steering.Directive
	var kind, status string
	var deliveredAt sql.NullTime
	if err := scan(&d.ID, &d.ConversationID, &d.ProjectID, &kind, &d.Target, &d.Text,
		&d.Actor, &status, &d.CreatedAt, &deliveredAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	d.Kind = steering.Kind(kind)
	d.Status = steering.Status(status)
	if deliveredAt.Valid {
		d.DeliveredAt = deliveredAt.Time
	}
	return &d, nil
}

func clampSteeringLimit(limit int) int {
	if limit <= 0 {
		return 50
	}
	if limit > 200 {
		return 200
	}
	return limit
}
