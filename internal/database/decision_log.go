package database

import (
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

// DecisionLogEntry is one structured, explainable step in an agent's reasoning:
// what it hypothesized, what it did, why, and what happened. It is a durable
// audit artifact, distinct from the free-form process_details event stream.
type DecisionLogEntry struct {
	ID             string    `json:"id"`
	ConversationID string    `json:"conversation_id,omitempty"`
	ProjectID      string    `json:"project_id,omitempty"`
	Sequence       int       `json:"sequence"`
	Hypothesis     string    `json:"hypothesis"`
	Action         string    `json:"action"`
	Rationale      string    `json:"rationale"`
	Result         string    `json:"result"`
	Tokens         int       `json:"tokens"`
	CreatedAt      time.Time `json:"created_at"`
}

// maxDecisionFieldRunes bounds each free-text field so a single entry cannot
// bloat the ledger.
const maxDecisionFieldRunes = 4000

// sanitizeDecisionField trims, collapses control characters, and bounds length.
func sanitizeDecisionField(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if len([]rune(s)) > maxDecisionFieldRunes {
		s = strings.TrimSpace(string([]rune(s)[:maxDecisionFieldRunes])) + "…"
	}
	return s
}

// RecordDecision persists one decision-log entry. An entry with no hypothesis,
// action, or rationale is rejected as it would carry no explanatory value.
// Sequence is auto-assigned within the conversation/project scope when zero.
func (db *DB) RecordDecision(e *DecisionLogEntry) (*DecisionLogEntry, error) {
	if e == nil {
		return nil, fmt.Errorf("decision entry is nil")
	}
	e.Hypothesis = sanitizeDecisionField(e.Hypothesis)
	e.Action = sanitizeDecisionField(e.Action)
	e.Rationale = sanitizeDecisionField(e.Rationale)
	e.Result = sanitizeDecisionField(e.Result)
	if e.Hypothesis == "" && e.Action == "" && e.Rationale == "" {
		return nil, fmt.Errorf("decision entry requires at least one of hypothesis, action, or rationale")
	}
	if e.ID == "" {
		e.ID = uuid.NewString()
	}
	if e.CreatedAt.IsZero() {
		e.CreatedAt = time.Now().UTC()
	}
	if e.Tokens < 0 {
		e.Tokens = 0
	}

	if e.Sequence <= 0 {
		var next int
		err := db.QueryRow(
			`SELECT COALESCE(MAX(sequence), 0) + 1 FROM decision_log
			  WHERE COALESCE(conversation_id,'') = ? AND COALESCE(project_id,'') = ?`,
			e.ConversationID, e.ProjectID,
		).Scan(&next)
		if err != nil {
			return nil, fmt.Errorf("compute decision sequence failed: %w", err)
		}
		e.Sequence = next
	}

	if _, err := db.Exec(
		`INSERT INTO decision_log
			(id, conversation_id, project_id, sequence, hypothesis, action, rationale, result, tokens, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		e.ID, nullIfEmpty(e.ConversationID), nullIfEmpty(e.ProjectID), e.Sequence,
		e.Hypothesis, e.Action, e.Rationale, e.Result, e.Tokens, e.CreatedAt,
	); err != nil {
		return nil, fmt.Errorf("insert decision failed: %w", err)
	}
	return e, nil
}

// DecisionLogFilter scopes a decision-log query. Empty fields are ignored.
type DecisionLogFilter struct {
	ProjectID      string
	ConversationID string
}

// ListDecisions returns decision-log entries newest-first.
func (db *DB) ListDecisions(filter DecisionLogFilter, limit, offset int) ([]*DecisionLogEntry, error) {
	if limit <= 0 {
		limit = 100
	}
	if limit > 1000 {
		limit = 1000
	}
	if offset < 0 {
		offset = 0
	}

	query := `SELECT id, COALESCE(conversation_id,''), COALESCE(project_id,''), sequence,
	                 hypothesis, action, rationale, result, tokens, created_at
	            FROM decision_log WHERE 1=1`
	var args []interface{}
	if strings.TrimSpace(filter.ProjectID) != "" {
		query += " AND project_id = ?"
		args = append(args, strings.TrimSpace(filter.ProjectID))
	}
	if strings.TrimSpace(filter.ConversationID) != "" {
		query += " AND conversation_id = ?"
		args = append(args, strings.TrimSpace(filter.ConversationID))
	}
	query += " ORDER BY created_at DESC, sequence DESC LIMIT ? OFFSET ?"
	args = append(args, limit, offset)

	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("list decisions failed: %w", err)
	}
	defer rows.Close()

	out := make([]*DecisionLogEntry, 0)
	for rows.Next() {
		var e DecisionLogEntry
		if err := rows.Scan(&e.ID, &e.ConversationID, &e.ProjectID, &e.Sequence,
			&e.Hypothesis, &e.Action, &e.Rationale, &e.Result, &e.Tokens, &e.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan decision failed: %w", err)
		}
		out = append(out, &e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate decisions failed: %w", err)
	}
	return out, nil
}

// CountDecisions counts decision-log entries matching the filter.
func (db *DB) CountDecisions(filter DecisionLogFilter) (int, error) {
	query := `SELECT COUNT(*) FROM decision_log WHERE 1=1`
	var args []interface{}
	if strings.TrimSpace(filter.ProjectID) != "" {
		query += " AND project_id = ?"
		args = append(args, strings.TrimSpace(filter.ProjectID))
	}
	if strings.TrimSpace(filter.ConversationID) != "" {
		query += " AND conversation_id = ?"
		args = append(args, strings.TrimSpace(filter.ConversationID))
	}
	var count int
	if err := db.QueryRow(query, args...).Scan(&count); err != nil {
		return 0, fmt.Errorf("count decisions failed: %w", err)
	}
	return count, nil
}
