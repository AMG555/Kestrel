package database

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"kestrel/internal/threatmodel"
)

// UpsertThreatModel stores a threat model under (project_id, identity),
// preserving the original creation time and advancing the version on each
// update. The identity is derived from the target when the caller left it
// empty, and the model is normalized and validated before it is written, so a
// malformed model can never reach the store.
func (db *DB) UpsertThreatModel(m *threatmodel.Model) (*threatmodel.Model, error) {
	if m == nil {
		return nil, fmt.Errorf("threat model is nil")
	}
	m.ProjectID = strings.TrimSpace(m.ProjectID)
	if m.ProjectID == "" {
		return nil, fmt.Errorf("threat model requires a project id")
	}
	if err := m.Normalize(); err != nil {
		return nil, err
	}

	existing, err := db.GetThreatModel(m.ProjectID, m.Identity)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	if existing != nil {
		m.CreatedAt = existing.CreatedAt
		m.Version = existing.Version + 1
	} else {
		if m.CreatedAt.IsZero() {
			m.CreatedAt = now
		}
	}
	m.UpdatedAt = now

	body, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("encode threat model: %w", err)
	}
	if _, err := db.Exec(
		`INSERT INTO threat_models (identity, project_id, target, summary, version, body_json, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(project_id, identity) DO UPDATE SET
		     target = excluded.target,
		     summary = excluded.summary,
		     version = excluded.version,
		     body_json = excluded.body_json,
		     updated_at = excluded.updated_at`,
		m.Identity, m.ProjectID, m.Target, m.Summary, m.Version, string(body), m.CreatedAt, m.UpdatedAt,
	); err != nil {
		return nil, fmt.Errorf("save threat model failed: %w", err)
	}
	return m, nil
}

// GetThreatModel returns the stored model for a project and normalized
// identity, or nil when none has been recorded.
func (db *DB) GetThreatModel(projectID, identity string) (*threatmodel.Model, error) {
	projectID = strings.TrimSpace(projectID)
	identity = strings.TrimSpace(identity)
	if projectID == "" || identity == "" {
		return nil, fmt.Errorf("project id and identity are required")
	}
	row := db.QueryRow(
		`SELECT body_json FROM threat_models WHERE project_id = ? AND identity = ?`,
		projectID, identity,
	)
	var body string
	if err := row.Scan(&body); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("get threat model failed: %w", err)
	}
	var m threatmodel.Model
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		return nil, fmt.Errorf("decode threat model: %w", err)
	}
	return &m, nil
}

// ListThreatModels returns a project's threat models, most recently updated
// first.
func (db *DB) ListThreatModels(projectID string) ([]*threatmodel.Model, error) {
	projectID = strings.TrimSpace(projectID)
	if projectID == "" {
		return nil, fmt.Errorf("project id is required")
	}
	rows, err := db.Query(
		`SELECT body_json FROM threat_models WHERE project_id = ? ORDER BY updated_at DESC, identity ASC`,
		projectID,
	)
	if err != nil {
		return nil, fmt.Errorf("list threat models failed: %w", err)
	}
	defer rows.Close()

	out := make([]*threatmodel.Model, 0)
	for rows.Next() {
		var body string
		if err := rows.Scan(&body); err != nil {
			return nil, fmt.Errorf("scan threat model failed: %w", err)
		}
		var m threatmodel.Model
		if err := json.Unmarshal([]byte(body), &m); err != nil {
			return nil, fmt.Errorf("decode threat model: %w", err)
		}
		out = append(out, &m)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate threat models failed: %w", err)
	}
	return out, nil
}

// DeleteThreatModel removes a project's model for one identity. It reports
// whether a row was actually removed.
func (db *DB) DeleteThreatModel(projectID, identity string) (bool, error) {
	projectID = strings.TrimSpace(projectID)
	identity = strings.TrimSpace(identity)
	if projectID == "" || identity == "" {
		return false, fmt.Errorf("project id and identity are required")
	}
	res, err := db.Exec(`DELETE FROM threat_models WHERE project_id = ? AND identity = ?`, projectID, identity)
	if err != nil {
		return false, fmt.Errorf("delete threat model failed: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("delete threat model failed: %w", err)
	}
	return n > 0, nil
}
