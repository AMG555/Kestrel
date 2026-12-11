package database

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"kestrel/internal/mailbox"

	"github.com/google/uuid"
)

const agentMessageColumns = `id, conversation_id, project_id, from_agent, to_agent, kind, subject, body, reply_to, status, created_at, delivered_at`

// SendAgentMessage persists a message, stamping an id, a pending status and a
// creation time when absent. It validates the message against the closed
// vocabularies so the mailbox cannot become a free-text dumping ground.
func (db *DB) SendAgentMessage(m *mailbox.Message) (*mailbox.Message, error) {
	if m == nil {
		return nil, fmt.Errorf("message is nil")
	}
	if err := m.Normalize(); err != nil {
		return nil, err
	}
	if m.ID == "" {
		m.ID = uuid.NewString()
	}
	m.Status = mailbox.StatusPending
	if m.CreatedAt.IsZero() {
		m.CreatedAt = time.Now().UTC()
	}

	if _, err := db.Exec(
		`INSERT INTO agent_messages (`+agentMessageColumns+`)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		m.ID, m.ConversationID, m.ProjectID, m.FromAgent, m.ToAgent,
		string(m.Kind), m.Subject, m.Body, m.ReplyTo, string(m.Status), m.CreatedAt, nil,
	); err != nil {
		return nil, fmt.Errorf("send agent message failed: %w", err)
	}
	return m, nil
}

// GetAgentMessage returns one message by id, or nil when it does not exist.
func (db *DB) GetAgentMessage(id string) (*mailbox.Message, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, fmt.Errorf("message id is required")
	}
	row := db.QueryRow(`SELECT `+agentMessageColumns+` FROM agent_messages WHERE id = ?`, id)
	m, err := scanAgentMessage(row.Scan)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return m, nil
}

// ListAgentMessages returns a recipient's messages in a conversation, oldest
// first. Only pending messages are returned unless includeDelivered is set, and
// the listing never changes a message's status.
func (db *DB) ListAgentMessages(conversationID, toAgent string, includeDelivered bool, limit int) ([]*mailbox.Message, error) {
	toAgent = strings.TrimSpace(toAgent)
	if toAgent == "" {
		return nil, fmt.Errorf("recipient is required")
	}
	limit = clampAgentMessageLimit(limit)
	query := `SELECT ` + agentMessageColumns + ` FROM agent_messages WHERE to_agent = ?`
	args := []interface{}{toAgent}
	if conv := strings.TrimSpace(conversationID); conv != "" {
		query += ` AND conversation_id = ?`
		args = append(args, conv)
	}
	if includeDelivered {
		query += ` AND status IN (?, ?)`
		args = append(args, string(mailbox.StatusPending), string(mailbox.StatusDelivered))
	} else {
		query += ` AND status = ?`
		args = append(args, string(mailbox.StatusPending))
	}
	query += ` ORDER BY created_at ASC, id ASC LIMIT ?`
	args = append(args, limit)

	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("list agent messages failed: %w", err)
	}
	defer rows.Close()

	out := make([]*mailbox.Message, 0)
	for rows.Next() {
		m, err := scanAgentMessage(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate agent messages failed: %w", err)
	}
	return out, nil
}

// ClaimAgentMessages returns a recipient's pending messages and marks them
// delivered in one transaction, so a recipient that reads the same inbox twice
// does not see the same message as new.
func (db *DB) ClaimAgentMessages(conversationID, toAgent string, limit int) ([]*mailbox.Message, error) {
	toAgent = strings.TrimSpace(toAgent)
	if toAgent == "" {
		return nil, fmt.Errorf("recipient is required")
	}
	limit = clampAgentMessageLimit(limit)
	conv := strings.TrimSpace(conversationID)

	tx, err := db.Begin()
	if err != nil {
		return nil, fmt.Errorf("claim agent messages failed: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	query := `SELECT ` + agentMessageColumns + ` FROM agent_messages WHERE to_agent = ? AND status = ?`
	args := []interface{}{toAgent, string(mailbox.StatusPending)}
	if conv != "" {
		query += ` AND conversation_id = ?`
		args = append(args, conv)
	}
	query += ` ORDER BY created_at ASC, id ASC LIMIT ?`
	args = append(args, limit)

	rows, err := tx.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("claim agent messages failed: %w", err)
	}
	claimed := make([]*mailbox.Message, 0)
	for rows.Next() {
		m, err := scanAgentMessage(rows.Scan)
		if err != nil {
			rows.Close()
			return nil, err
		}
		claimed = append(claimed, m)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, fmt.Errorf("iterate agent messages failed: %w", err)
	}
	rows.Close()

	now := time.Now().UTC()
	for _, m := range claimed {
		if _, err := tx.Exec(`UPDATE agent_messages SET status = ?, delivered_at = ? WHERE id = ?`,
			string(mailbox.StatusDelivered), now, m.ID); err != nil {
			return nil, fmt.Errorf("mark agent message delivered failed: %w", err)
		}
		m.Status = mailbox.StatusDelivered
		m.DeliveredAt = now
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("claim agent messages failed: %w", err)
	}
	return claimed, nil
}

// AckAgentMessage marks a message acknowledged. It reports whether a message
// was updated (already-acked messages report false).
func (db *DB) AckAgentMessage(id string) (bool, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return false, fmt.Errorf("message id is required")
	}
	res, err := db.Exec(`UPDATE agent_messages SET status = ? WHERE id = ? AND status != ?`,
		string(mailbox.StatusAcked), id, string(mailbox.StatusAcked))
	if err != nil {
		return false, fmt.Errorf("ack agent message failed: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("ack agent message failed: %w", err)
	}
	return n > 0, nil
}

// CountPendingAgentMessages returns how many pending messages await a recipient
// in a conversation, used by the wait loop.
func (db *DB) CountPendingAgentMessages(conversationID, toAgent string) (int, error) {
	toAgent = strings.TrimSpace(toAgent)
	if toAgent == "" {
		return 0, fmt.Errorf("recipient is required")
	}
	query := `SELECT COUNT(*) FROM agent_messages WHERE to_agent = ? AND status = ?`
	args := []interface{}{toAgent, string(mailbox.StatusPending)}
	if conv := strings.TrimSpace(conversationID); conv != "" {
		query += ` AND conversation_id = ?`
		args = append(args, conv)
	}
	var count int
	if err := db.QueryRow(query, args...).Scan(&count); err != nil {
		return 0, fmt.Errorf("count agent messages failed: %w", err)
	}
	return count, nil
}

// scanAgentMessage reads one message row through the given Scan function.
func scanAgentMessage(scan func(...interface{}) error) (*mailbox.Message, error) {
	var m mailbox.Message
	var kind, status string
	var deliveredAt sql.NullTime
	if err := scan(&m.ID, &m.ConversationID, &m.ProjectID, &m.FromAgent, &m.ToAgent,
		&kind, &m.Subject, &m.Body, &m.ReplyTo, &status, &m.CreatedAt, &deliveredAt); err != nil {
		return nil, err
	}
	m.Kind = mailbox.Kind(kind)
	m.Status = mailbox.Status(status)
	if deliveredAt.Valid {
		m.DeliveredAt = deliveredAt.Time
	}
	return &m, nil
}

func clampAgentMessageLimit(limit int) int {
	if limit <= 0 {
		return 50
	}
	if limit > 200 {
		return 200
	}
	return limit
}
