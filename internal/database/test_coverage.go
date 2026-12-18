package database

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"kestrel/internal/testcoverage"

	"github.com/google/uuid"
)

// UpsertTestCoverageEntry stores one agent-reported surface x risk-area entry.
// The pair (project_id, surface, risk_area) is unique: recording the same pair
// again updates the outcome, note and linked finding rather than adding a
// duplicate row, while preserving the original id and creation time.
func (db *DB) UpsertTestCoverageEntry(entry *testcoverage.Entry) (*testcoverage.Entry, error) {
	if entry == nil {
		return nil, fmt.Errorf("coverage entry is nil")
	}
	if err := testcoverage.NormalizeEntry(entry); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	if entry.ID == "" {
		entry.ID = uuid.New().String()
	}
	if entry.CreatedAt.IsZero() {
		entry.CreatedAt = now
	}
	entry.UpdatedAt = now

	_, err := db.Exec(
		`INSERT INTO test_coverage_entries
			(id, project_id, conversation_id, surface, risk_area, outcome, note, vulnerability_id, provenance, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(project_id, surface, risk_area) DO UPDATE SET
			conversation_id = excluded.conversation_id,
			outcome = excluded.outcome,
			note = excluded.note,
			vulnerability_id = excluded.vulnerability_id,
			provenance = excluded.provenance,
			updated_at = excluded.updated_at`,
		entry.ID, entry.ProjectID, entry.ConversationID, entry.Surface, entry.RiskArea, entry.Outcome,
		entry.Note, entry.VulnerabilityID, entry.Provenance, entry.CreatedAt, entry.UpdatedAt,
	)
	if err != nil {
		return nil, fmt.Errorf("save test coverage entry failed: %w", err)
	}

	var stored testcoverage.Entry
	err = db.QueryRow(
		`SELECT id, project_id, COALESCE(conversation_id,''), surface, risk_area, outcome,
		        COALESCE(note,''), COALESCE(vulnerability_id,''), COALESCE(provenance,''), created_at, updated_at
		 FROM test_coverage_entries WHERE project_id = ? AND surface = ? AND risk_area = ?`,
		entry.ProjectID, entry.Surface, entry.RiskArea,
	).Scan(
		&stored.ID, &stored.ProjectID, &stored.ConversationID, &stored.Surface, &stored.RiskArea,
		&stored.Outcome, &stored.Note, &stored.VulnerabilityID, &stored.Provenance, &stored.CreatedAt, &stored.UpdatedAt,
	)
	if err != nil {
		return nil, fmt.Errorf("read saved test coverage entry failed: %w", err)
	}
	return &stored, nil
}

// ListTestCoverageEntries returns a project's agent-reported coverage ledger in
// stable surface/risk-area order.
func (db *DB) ListTestCoverageEntries(projectID string, filter testcoverage.Filter) ([]*testcoverage.Entry, error) {
	projectID = strings.TrimSpace(projectID)
	if projectID == "" {
		return nil, fmt.Errorf("project id is required")
	}
	query := `SELECT id, project_id, COALESCE(conversation_id,''), surface, risk_area, outcome,
	                 COALESCE(note,''), COALESCE(vulnerability_id,''), COALESCE(provenance,''), created_at, updated_at
	          FROM test_coverage_entries WHERE project_id = ?`
	args := []interface{}{projectID}
	if v := strings.TrimSpace(filter.Surface); v != "" {
		query += " AND surface = ?"
		args = append(args, v)
	}
	if v := strings.TrimSpace(filter.RiskArea); v != "" {
		normalized, err := testcoverage.NormalizeRiskArea(v)
		if err != nil {
			return nil, err
		}
		query += " AND risk_area = ?"
		args = append(args, normalized)
	}
	if v := strings.TrimSpace(filter.Outcome); v != "" {
		normalized, err := testcoverage.NormalizeOutcome(v)
		if err != nil {
			return nil, err
		}
		query += " AND outcome = ?"
		args = append(args, normalized)
	}
	query += " ORDER BY LOWER(surface) ASC, surface ASC, risk_area ASC, id ASC"

	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("query test coverage entries failed: %w", err)
	}
	defer rows.Close()

	out := make([]*testcoverage.Entry, 0)
	for rows.Next() {
		var e testcoverage.Entry
		if err := rows.Scan(
			&e.ID, &e.ProjectID, &e.ConversationID, &e.Surface, &e.RiskArea, &e.Outcome,
			&e.Note, &e.VulnerabilityID, &e.Provenance, &e.CreatedAt, &e.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan test coverage entry failed: %w", err)
		}
		out = append(out, &e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate test coverage entries failed: %w", err)
	}
	return out, nil
}

// GetTestCoverageEntry fetches one entry by id; mostly useful for tests and
// audit lookups. It returns nil, nil when not found.
func (db *DB) GetTestCoverageEntry(id string) (*testcoverage.Entry, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, fmt.Errorf("coverage entry id is required")
	}
	var e testcoverage.Entry
	err := db.QueryRow(
		`SELECT id, project_id, COALESCE(conversation_id,''), surface, risk_area, outcome,
		        COALESCE(note,''), COALESCE(vulnerability_id,''), COALESCE(provenance,''), created_at, updated_at
		 FROM test_coverage_entries WHERE id = ?`, id,
	).Scan(
		&e.ID, &e.ProjectID, &e.ConversationID, &e.Surface, &e.RiskArea, &e.Outcome,
		&e.Note, &e.VulnerabilityID, &e.Provenance, &e.CreatedAt, &e.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("get test coverage entry failed: %w", err)
	}
	return &e, nil
}
