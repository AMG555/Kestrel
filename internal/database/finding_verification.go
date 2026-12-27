package database

import (
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

// FindingVerification records the outcome of a non-LLM verification run for a
// finding. Verdict is one of "verified", "refuted", or "inconclusive".
type FindingVerification struct {
	ID              string    `json:"id"`
	VulnerabilityID string    `json:"vulnerability_id"`
	ProjectID       string    `json:"project_id,omitempty"`
	Verdict         string    `json:"verdict"`
	Method          string    `json:"method,omitempty"`
	Evidence        string    `json:"evidence,omitempty"`
	RecipeJSON      string    `json:"recipe_json,omitempty"`
	ObservedAt      time.Time `json:"observed_at"`
	CreatedAt       time.Time `json:"created_at"`
}

// validVerdicts is a closed vocabulary; anything else is rejected so the store
// cannot become a dumping ground for free-text outcomes.
var validVerdicts = map[string]bool{
	"verified":     true,
	"refuted":      true,
	"inconclusive": true,
}

// SaveVerification persists a verification result, stamping an id and time when
// absent. It validates the verdict against the closed vocabulary.
func (db *DB) SaveVerification(v *FindingVerification) (*FindingVerification, error) {
	if v == nil {
		return nil, fmt.Errorf("verification is nil")
	}
	v.VulnerabilityID = strings.TrimSpace(v.VulnerabilityID)
	if v.VulnerabilityID == "" {
		return nil, fmt.Errorf("verification requires a vulnerability id")
	}
	v.Verdict = strings.ToLower(strings.TrimSpace(v.Verdict))
	if !validVerdicts[v.Verdict] {
		return nil, fmt.Errorf("invalid verification verdict %q (want verified, refuted, or inconclusive)", v.Verdict)
	}
	v.ProjectID = strings.TrimSpace(v.ProjectID)
	v.Method = strings.TrimSpace(v.Method)
	v.Evidence = sanitizeSuppressionText(v.Evidence)
	if v.ID == "" {
		v.ID = uuid.NewString()
	}
	if v.ObservedAt.IsZero() {
		v.ObservedAt = time.Now().UTC()
	}
	if v.CreatedAt.IsZero() {
		v.CreatedAt = time.Now().UTC()
	}

	if _, err := db.Exec(
		`INSERT INTO finding_verifications (id, vulnerability_id, project_id, verdict, method, evidence, recipe_json, observed_at, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		v.ID, v.VulnerabilityID, v.ProjectID, v.Verdict, v.Method, v.Evidence, v.RecipeJSON, v.ObservedAt, v.CreatedAt,
	); err != nil {
		return nil, fmt.Errorf("save verification failed: %w", err)
	}
	return v, nil
}

// GetLatestVerification returns the most recent verification for a finding, or
// nil when none exists.
func (db *DB) GetLatestVerification(vulnerabilityID string) (*FindingVerification, error) {
	vulnerabilityID = strings.TrimSpace(vulnerabilityID)
	if vulnerabilityID == "" {
		return nil, fmt.Errorf("vulnerability id is required")
	}
	row := db.QueryRow(
		`SELECT id, vulnerability_id, project_id, verdict, method, evidence, recipe_json, observed_at, created_at
		 FROM finding_verifications WHERE vulnerability_id = ? ORDER BY observed_at DESC LIMIT 1`,
		vulnerabilityID,
	)
	var v FindingVerification
	if err := row.Scan(&v.ID, &v.VulnerabilityID, &v.ProjectID, &v.Verdict, &v.Method, &v.Evidence, &v.RecipeJSON, &v.ObservedAt, &v.CreatedAt); err != nil {
		if strings.Contains(err.Error(), "no rows") {
			return nil, nil
		}
		return nil, fmt.Errorf("get latest verification failed: %w", err)
	}
	return &v, nil
}

// ListVerifications returns verifications for a project (all projects when
// projectID is empty), newest first.
func (db *DB) ListVerifications(projectID string) ([]*FindingVerification, error) {
	return db.ListVerificationsForAccess(projectID, RBACListAccess{Scope: RBACScopeAll})
}

// ListVerificationsForAccess returns verifications whose finding is visible to
// the access scope.
func (db *DB) ListVerificationsForAccess(projectID string, access RBACListAccess) ([]*FindingVerification, error) {
	query := `SELECT id, vulnerability_id, project_id, verdict, method, evidence, recipe_json, observed_at, created_at FROM finding_verifications WHERE 1=1`
	args := []interface{}{}
	if strings.TrimSpace(projectID) != "" {
		query += ` AND project_id = ?`
		args = append(args, strings.TrimSpace(projectID))
	}
	if access.Scope != RBACScopeAll {
		if strings.TrimSpace(access.UserID) == "" {
			query += ` AND 1=0`
		} else {
			query += ` AND vulnerability_id IN (SELECT id FROM vulnerabilities WHERE 1=1`
			query, args = appendVulnerabilityAccessFilter(query, args, access)
			query += `)`
		}
	}
	query += ` ORDER BY observed_at DESC`

	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("list verifications failed: %w", err)
	}
	defer rows.Close()

	out := make([]*FindingVerification, 0)
	for rows.Next() {
		var v FindingVerification
		if err := rows.Scan(&v.ID, &v.VulnerabilityID, &v.ProjectID, &v.Verdict, &v.Method, &v.Evidence, &v.RecipeJSON, &v.ObservedAt, &v.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan verification failed: %w", err)
		}
		out = append(out, &v)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate verifications failed: %w", err)
	}
	return out, nil
}

// VerificationMap returns the latest verdict per vulnerability id for a project
// (all projects when projectID is empty).
func (db *DB) VerificationMap(projectID string) (map[string]string, error) {
	return db.VerificationMapForAccess(projectID, RBACListAccess{Scope: RBACScopeAll})
}

// VerificationMapForAccess returns the latest verdict per visible vulnerability
// id for the access scope.
func (db *DB) VerificationMapForAccess(projectID string, access RBACListAccess) (map[string]string, error) {
	list, err := db.ListVerificationsForAccess(projectID, access)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(list))
	for _, v := range list {
		if _, exists := out[v.VulnerabilityID]; !exists {
			out[v.VulnerabilityID] = v.Verdict
		}
	}
	return out, nil
}
