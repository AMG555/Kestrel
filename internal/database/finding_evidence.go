package database

import (
	"fmt"
	"strings"
	"time"

	"kestrel/internal/artifact"

	"github.com/google/uuid"
)

// FindingEvidence is one content-addressed artifact bound to a finding: the
// exact bytes that demonstrate, verify or support it, with the SHA-256 of those
// bytes recorded so a report can re-verify the artifact at export time.
//
// Content is stored verbatim (bounded by artifact.MaxContentBytes), while Note
// is a short single-line label; the two are treated differently so a multi-line
// capture is never flattened into an unreadable one-liner.
type FindingEvidence struct {
	ID              string    `json:"id"`
	VulnerabilityID string    `json:"vulnerability_id"`
	ProjectID       string    `json:"project_id,omitempty"`
	ConversationID  string    `json:"conversation_id,omitempty"`
	Kind            string    `json:"kind"`
	Role            string    `json:"role"`
	Note            string    `json:"note,omitempty"`
	Content         string    `json:"content,omitempty"`
	SHA256          string    `json:"sha256"`
	Size            int64     `json:"size"`
	Origin          string    `json:"origin"`
	SourceExecution string    `json:"source_execution_id,omitempty"`
	Actor           string    `json:"actor,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
}

// AddFindingEvidence persists one artifact, stamping its id, creation time and
// content address. The kind, role and origin are validated against the closed
// vocabularies and the content is bounded, so the store cannot become a dumping
// ground for free-text or an over-cap capture with a hash that covers only part
// of it.
func (db *DB) AddFindingEvidence(e *FindingEvidence) (*FindingEvidence, error) {
	if e == nil {
		return nil, fmt.Errorf("evidence is nil")
	}
	e.VulnerabilityID = strings.TrimSpace(e.VulnerabilityID)
	if e.VulnerabilityID == "" {
		return nil, fmt.Errorf("evidence requires a vulnerability id")
	}
	kind, err := artifact.NormalizeKind(e.Kind)
	if err != nil {
		return nil, err
	}
	role, err := artifact.NormalizeRole(e.Role)
	if err != nil {
		return nil, err
	}
	origin, err := artifact.NormalizeOrigin(e.Origin)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(e.Content) == "" {
		return nil, fmt.Errorf("evidence content is required")
	}
	if len(e.Content) > artifact.MaxContentBytes {
		return nil, fmt.Errorf("evidence content is %d bytes, over the %d-byte cap", len(e.Content), artifact.MaxContentBytes)
	}

	e.Kind = string(kind)
	e.Role = string(role)
	e.Origin = string(origin)
	e.Note = boundEvidenceNote(e.Note)
	e.ProjectID = strings.TrimSpace(e.ProjectID)
	e.ConversationID = strings.TrimSpace(e.ConversationID)
	e.SourceExecution = strings.TrimSpace(e.SourceExecution)
	e.Actor = strings.TrimSpace(e.Actor)
	e.Size = int64(len(e.Content))
	e.SHA256 = artifact.Hash(e.Content)
	if e.ID == "" {
		e.ID = uuid.NewString()
	}
	if e.CreatedAt.IsZero() {
		e.CreatedAt = time.Now().UTC()
	}

	if _, err := db.Exec(
		`INSERT INTO finding_evidence (id, vulnerability_id, project_id, conversation_id, kind, role, note, content, sha256, size, origin, source_execution_id, actor, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		e.ID, e.VulnerabilityID, e.ProjectID, e.ConversationID, e.Kind, e.Role, e.Note, e.Content, e.SHA256, e.Size, e.Origin, e.SourceExecution, e.Actor, e.CreatedAt,
	); err != nil {
		return nil, fmt.Errorf("save finding evidence failed: %w", err)
	}
	return e, nil
}

// ListFindingEvidence returns the artifacts bound to one finding, oldest first
// and id-tiebroken so the order is stable across reads.
func (db *DB) ListFindingEvidence(vulnerabilityID string) ([]*FindingEvidence, error) {
	vulnerabilityID = strings.TrimSpace(vulnerabilityID)
	if vulnerabilityID == "" {
		return nil, fmt.Errorf("vulnerability id is required")
	}
	rows, err := db.Query(
		`SELECT id, vulnerability_id, project_id, conversation_id, kind, role, note, content, sha256, size, origin, source_execution_id, actor, created_at
		 FROM finding_evidence WHERE vulnerability_id = ? ORDER BY created_at ASC, id ASC`,
		vulnerabilityID,
	)
	if err != nil {
		return nil, fmt.Errorf("list finding evidence failed: %w", err)
	}
	defer rows.Close()

	out := make([]*FindingEvidence, 0)
	for rows.Next() {
		var e FindingEvidence
		if err := rows.Scan(&e.ID, &e.VulnerabilityID, &e.ProjectID, &e.ConversationID, &e.Kind, &e.Role, &e.Note, &e.Content, &e.SHA256, &e.Size, &e.Origin, &e.SourceExecution, &e.Actor, &e.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan finding evidence failed: %w", err)
		}
		out = append(out, &e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate finding evidence failed: %w", err)
	}
	return out, nil
}

// EvidenceByVulnerability returns the artifacts for every finding of a project
// (all projects when projectID is empty), keyed by vulnerability id and ordered
// within each finding oldest first. It is one query for a report that renders
// every finding's evidence.
func (db *DB) EvidenceByVulnerability(projectID string) (map[string][]*FindingEvidence, error) {
	return db.EvidenceByVulnerabilityForAccess(projectID, RBACListAccess{Scope: RBACScopeAll})
}

// EvidenceByVulnerabilityForAccess returns artifacts for findings visible to
// the access scope, keyed by vulnerability id.
func (db *DB) EvidenceByVulnerabilityForAccess(projectID string, access RBACListAccess) (map[string][]*FindingEvidence, error) {
	projectID = strings.TrimSpace(projectID)
	query := `SELECT id, vulnerability_id, project_id, conversation_id, kind, role, note, content, sha256, size, origin, source_execution_id, actor, created_at FROM finding_evidence WHERE 1=1`
	args := []interface{}{}
	if projectID != "" {
		query += ` AND project_id = ?`
		args = append(args, projectID)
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
	query += ` ORDER BY vulnerability_id ASC, created_at ASC, id ASC`

	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("list finding evidence failed: %w", err)
	}
	defer rows.Close()

	out := map[string][]*FindingEvidence{}
	for rows.Next() {
		var e FindingEvidence
		if err := rows.Scan(&e.ID, &e.VulnerabilityID, &e.ProjectID, &e.ConversationID, &e.Kind, &e.Role, &e.Note, &e.Content, &e.SHA256, &e.Size, &e.Origin, &e.SourceExecution, &e.Actor, &e.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan finding evidence failed: %w", err)
		}
		cp := e
		out[e.VulnerabilityID] = append(out[e.VulnerabilityID], &cp)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate finding evidence failed: %w", err)
	}
	return out, nil
}

// boundEvidenceNote collapses a note to a single bounded line, so a stray
// newline or a pasted blob cannot bloat the label. The capture itself is kept
// verbatim elsewhere.
func boundEvidenceNote(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	s = strings.Join(strings.Fields(s), " ")
	r := []rune(s)
	if len(r) > artifact.MaxNoteRunes {
		s = strings.TrimSpace(string(r[:artifact.MaxNoteRunes]))
	}
	return s
}
