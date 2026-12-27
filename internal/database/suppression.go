package database

import (
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

// FindingSuppression records an acknowledged false positive (or otherwise
// accepted finding) keyed by the stable fingerprint used in SARIF
// partialFingerprints. Suppressed findings are still reported, but marked as
// suppressed so they stop generating new alerts and do not trip a CI gate.
type FindingSuppression struct {
	ID          string    `json:"id"`
	Fingerprint string    `json:"fingerprint"`
	ProjectID   string    `json:"project_id,omitempty"`
	Reason      string    `json:"reason"`
	Actor       string    `json:"actor,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
}

const maxSuppressionReasonRunes = 2000

func sanitizeSuppressionText(s string) string {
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
	if len([]rune(s)) > maxSuppressionReasonRunes {
		s = strings.TrimSpace(string([]rune(s)[:maxSuppressionReasonRunes]))
	}
	return s
}

// SuppressFinding inserts or updates a suppression for a fingerprint. The
// fingerprint is required. Re-suppressing an existing (fingerprint, project)
// pair updates the reason/actor rather than duplicating it.
func (db *DB) SuppressFinding(s *FindingSuppression) (*FindingSuppression, error) {
	if s == nil {
		return nil, fmt.Errorf("suppression is nil")
	}
	s.Fingerprint = strings.TrimSpace(s.Fingerprint)
	if s.Fingerprint == "" {
		return nil, fmt.Errorf("suppression requires a fingerprint")
	}
	s.ProjectID = strings.TrimSpace(s.ProjectID)
	s.Reason = sanitizeSuppressionText(s.Reason)
	s.Actor = sanitizeSuppressionText(s.Actor)
	if s.ID == "" {
		s.ID = uuid.NewString()
	}
	if s.CreatedAt.IsZero() {
		s.CreatedAt = time.Now().UTC()
	}

	if _, err := db.Exec(
		`INSERT INTO finding_suppressions (id, fingerprint, project_id, reason, actor, created_at)
		 VALUES (?, ?, ?, ?, ?, ?)
		 ON CONFLICT(fingerprint, project_id) DO UPDATE SET
		   reason = excluded.reason,
		   actor = excluded.actor,
		   created_at = excluded.created_at`,
		s.ID, s.Fingerprint, s.ProjectID, s.Reason, s.Actor, s.CreatedAt,
	); err != nil {
		return nil, fmt.Errorf("suppress finding failed: %w", err)
	}
	return s, nil
}

// UnsuppressFinding removes a suppression. It reports whether a row was removed.
func (db *DB) UnsuppressFinding(fingerprint, projectID string) (bool, error) {
	fingerprint = strings.TrimSpace(fingerprint)
	if fingerprint == "" {
		return false, fmt.Errorf("fingerprint is required")
	}
	res, err := db.Exec(
		`DELETE FROM finding_suppressions WHERE fingerprint = ? AND project_id = ?`,
		fingerprint, strings.TrimSpace(projectID),
	)
	if err != nil {
		return false, fmt.Errorf("unsuppress finding failed: %w", err)
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// ListSuppressions returns suppressions for a project (all projects when
// projectID is empty), newest first.
func (db *DB) ListSuppressions(projectID string) ([]*FindingSuppression, error) {
	return db.ListSuppressionsForAccess(projectID, RBACListAccess{Scope: RBACScopeAll})
}

// ListSuppressionsForAccess returns suppressions visible to the access scope.
// A project-scoped suppression is visible when its project is accessible; a
// global (empty-project) suppression is visible only when a visible finding
// shares its fingerprint, so a restricted caller cannot enumerate suppressions
// belonging to inaccessible findings or projects.
func (db *DB) ListSuppressionsForAccess(projectID string, access RBACListAccess) ([]*FindingSuppression, error) {
	query := `SELECT id, fingerprint, project_id, reason, actor, created_at FROM finding_suppressions WHERE 1=1`
	args := []interface{}{}
	if strings.TrimSpace(projectID) != "" {
		query += ` AND project_id = ?`
		args = append(args, strings.TrimSpace(projectID))
	}
	if access.Scope != RBACScopeAll {
		userID := strings.TrimSpace(access.UserID)
		if userID == "" {
			query += ` AND 1=0`
		} else {
			query += ` AND (
				(project_id IS NOT NULL AND project_id <> '' AND EXISTS (
					SELECT 1 FROM projects WHERE projects.id = finding_suppressions.project_id`
			query, args = appendProjectAccessFilter(query, args, userID, access.Scope)
			query += `))
				OR ((project_id IS NULL OR project_id = '') AND EXISTS (
					SELECT 1 FROM vulnerabilities WHERE vulnerabilities.fingerprint = finding_suppressions.fingerprint`
			query, args = appendVulnerabilityAccessFilter(query, args, access)
			query += `))
			)`
		}
	}
	query += ` ORDER BY created_at DESC`

	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("list suppressions failed: %w", err)
	}
	defer rows.Close()

	out := make([]*FindingSuppression, 0)
	for rows.Next() {
		var s FindingSuppression
		if err := rows.Scan(&s.ID, &s.Fingerprint, &s.ProjectID, &s.Reason, &s.Actor, &s.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan suppression failed: %w", err)
		}
		out = append(out, &s)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate suppressions failed: %w", err)
	}
	return out, nil
}

// SuppressionMap returns fingerprint→reason for a project, ready to feed the
// SARIF generator's RunOptions.Suppressions.
func (db *DB) SuppressionMap(projectID string) (map[string]string, error) {
	return db.SuppressionMapForAccess(projectID, RBACListAccess{Scope: RBACScopeAll})
}

// SuppressionMapForAccess returns fingerprint→reason for the suppressions the
// access scope may see.
func (db *DB) SuppressionMapForAccess(projectID string, access RBACListAccess) (map[string]string, error) {
	list, err := db.ListSuppressionsForAccess(projectID, access)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(list))
	for _, s := range list {
		out[s.Fingerprint] = s.Reason
	}
	return out, nil
}
