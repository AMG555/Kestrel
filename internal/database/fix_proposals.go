package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"kestrel/internal/autofix"

	"github.com/google/uuid"
)

// Fix proposal lifecycle states. A proposal starts pending and can move once to
// approved or rejected; decisions never apply, commit, push or merge anything.
const (
	FixProposalStatusPending  = "pending"
	FixProposalStatusApproved = "approved"
	FixProposalStatusRejected = "rejected"
)

var (
	// ErrFixProposalNotFound is returned when a proposal id does not exist.
	ErrFixProposalNotFound = errors.New("fix proposal not found")
	// ErrFixProposalConflict is returned when a decision targets a proposal that
	// is no longer pending.
	ErrFixProposalConflict = errors.New("fix proposal has already been decided")
)

// FixProposal is a persisted propose-only patch record. It stores bounded,
// credential-redacted content and never an absolute source root path. A person
// may approve or reject a proposal for review purposes; approving it does not
// apply it to any source tree.
type FixProposal struct {
	ID                 string               `json:"id"`
	Title              string               `json:"title"`
	Summary            string               `json:"summary"`
	Diff               string               `json:"diff"`
	Files              []autofix.FileChange `json:"files"`
	Verification       autofix.Verification `json:"verification"`
	VerificationStatus string               `json:"verification_status"`
	Status             string               `json:"status"`
	CreatedBy          string               `json:"created_by,omitempty"`
	CreatedByUserID    string               `json:"created_by_user_id,omitempty"`
	Reviewer           string               `json:"reviewer,omitempty"`
	ReviewComment      string               `json:"review_comment,omitempty"`
	CreatedAt          time.Time            `json:"created_at"`
	ReviewedAt         *time.Time           `json:"reviewed_at,omitempty"`
}

// FixProposalFilter filters a proposal listing. Status is optional.
type FixProposalFilter struct {
	Status string
	Limit  int
	Offset int
}

// CreateFixProposal inserts a new pending proposal. Input text is redacted again
// defensively so a record stored outside the proposal generator cannot leak a
// credential shape. Title and summary are bounded.
func (db *DB) CreateFixProposal(p *FixProposal) (*FixProposal, error) {
	if p == nil {
		return nil, fmt.Errorf("fix proposal is nil")
	}
	if strings.TrimSpace(p.ID) == "" {
		p.ID = uuid.New().String()
	}
	p.Status = FixProposalStatusPending
	p.Title = boundText(autofix.RedactText(strings.TrimSpace(p.Title)), 200)
	p.Summary = boundText(autofix.RedactText(strings.TrimSpace(p.Summary)), 4000)
	p.Diff = autofix.RedactText(p.Diff)
	p.Reviewer = ""
	p.ReviewComment = ""
	if p.CreatedAt.IsZero() {
		p.CreatedAt = time.Now().UTC()
	}
	if p.VerificationStatus == "" {
		p.VerificationStatus = p.Verification.Status
	}
	if p.VerificationStatus == "" {
		p.VerificationStatus = "not_configured"
	}
	if p.Files == nil {
		p.Files = []autofix.FileChange{}
	}
	if p.Verification.Tests == nil {
		p.Verification.Tests = []autofix.TestResult{}
	}
	if p.Verification.Status == "" {
		p.Verification.Status = p.VerificationStatus
	}

	filesJSON, err := json.Marshal(p.Files)
	if err != nil {
		return nil, fmt.Errorf("encode fix proposal files: %w", err)
	}
	verificationJSON, err := json.Marshal(p.Verification)
	if err != nil {
		return nil, fmt.Errorf("encode fix proposal verification: %w", err)
	}
	createdAt := p.CreatedAt.UTC().Format(time.RFC3339Nano)
	if _, err := db.Exec(`
		INSERT INTO fix_proposals (id, title, summary, diff, files_json, verification_json,
			verification_status, status, created_by, created_by_user_id, reviewer, review_comment, created_at, reviewed_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', '', ?, NULL)`,
		p.ID, p.Title, p.Summary, p.Diff, string(filesJSON), string(verificationJSON),
		p.VerificationStatus, p.Status, p.CreatedBy, p.CreatedByUserID, createdAt,
	); err != nil {
		return nil, fmt.Errorf("create fix proposal failed: %w", err)
	}
	return p, nil
}

// GetFixProposal returns one proposal by id.
func (db *DB) GetFixProposal(ctx context.Context, id string) (*FixProposal, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, ErrFixProposalNotFound
	}
	row := db.QueryRowContext(ctx, `
		SELECT id, title, summary, diff, files_json, verification_json, verification_status,
			status, created_by, created_by_user_id, reviewer, review_comment, created_at, reviewed_at
		FROM fix_proposals WHERE id = ?`, id)
	p, err := scanFixProposal(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrFixProposalNotFound
		}
		return nil, fmt.Errorf("get fix proposal failed: %w", err)
	}
	return p, nil
}

// ListFixProposals returns proposals newest first, optionally filtered by status.
func (db *DB) ListFixProposals(ctx context.Context, filter FixProposalFilter) ([]*FixProposal, error) {
	query := `SELECT id, title, summary, diff, files_json, verification_json, verification_status,
		status, created_by, created_by_user_id, reviewer, review_comment, created_at, reviewed_at
		FROM fix_proposals`
	where := []string{}
	args := []interface{}{}
	if status := strings.TrimSpace(filter.Status); status != "" {
		if !validFixProposalStatus(status) {
			return nil, fmt.Errorf("invalid fix proposal status %q", status)
		}
		where = append(where, "status = ?")
		args = append(args, status)
	}
	if len(where) > 0 {
		query += " WHERE " + strings.Join(where, " AND ")
	}
	limit := filter.Limit
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}
	query += " ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?"
	args = append(args, limit, offset)

	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list fix proposals failed: %w", err)
	}
	defer rows.Close()
	out := make([]*FixProposal, 0)
	for rows.Next() {
		p, scanErr := scanFixProposal(rows)
		if scanErr != nil {
			return nil, fmt.Errorf("scan fix proposal failed: %w", scanErr)
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate fix proposals failed: %w", err)
	}
	return out, nil
}

// CountFixProposals returns the number of proposals matching an optional status.
func (db *DB) CountFixProposals(ctx context.Context, status string) (int, error) {
	status = strings.TrimSpace(status)
	if status == "" {
		var n int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM fix_proposals`).Scan(&n); err != nil {
			return 0, fmt.Errorf("count fix proposals failed: %w", err)
		}
		return n, nil
	}
	if !validFixProposalStatus(status) {
		return 0, fmt.Errorf("invalid fix proposal status %q", status)
	}
	var n int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM fix_proposals WHERE status = ?`, status).Scan(&n); err != nil {
		return 0, fmt.Errorf("count fix proposals failed: %w", err)
	}
	return n, nil
}

// DecideFixProposal moves a pending proposal to approved or rejected. It records
// the reviewer, a bounded redacted comment and the reviewed time. A decision is
// only a review record: it never applies, commits, pushes or merges a patch.
func (db *DB) DecideFixProposal(ctx context.Context, id, decision, reviewer, comment string) (*FixProposal, error) {
	id = strings.TrimSpace(id)
	decision = strings.ToLower(strings.TrimSpace(decision))
	if decision != FixProposalStatusApproved && decision != FixProposalStatusRejected {
		return nil, fmt.Errorf("decision must be approved or rejected")
	}
	reviewer = boundText(autofix.RedactText(strings.TrimSpace(reviewer)), 200)
	comment = boundText(autofix.RedactText(strings.TrimSpace(comment)), 2000)
	now := time.Now().UTC()
	res, err := db.ExecContext(ctx, `
		UPDATE fix_proposals
		SET status = ?, reviewer = ?, review_comment = ?, reviewed_at = ?
		WHERE id = ? AND status = ?`,
		decision, reviewer, comment, now.Format(time.RFC3339Nano), id, FixProposalStatusPending)
	if err != nil {
		return nil, fmt.Errorf("decide fix proposal failed: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return nil, err
	}
	if n == 0 {
		// Distinguish a missing proposal from one already decided.
		_, getErr := db.GetFixProposal(ctx, id)
		if getErr != nil {
			if errors.Is(getErr, ErrFixProposalNotFound) {
				return nil, ErrFixProposalNotFound
			}
			return nil, getErr
		}
		return nil, ErrFixProposalConflict
	}
	return db.GetFixProposal(ctx, id)
}

type fixProposalScanner interface {
	Scan(dest ...interface{}) error
}

func scanFixProposal(row fixProposalScanner) (*FixProposal, error) {
	var (
		p                           FixProposal
		filesJSON, verificationJSON string
		createdAt                   string
		reviewedAt                  sql.NullString
	)
	if err := row.Scan(&p.ID, &p.Title, &p.Summary, &p.Diff, &filesJSON, &verificationJSON,
		&p.VerificationStatus, &p.Status, &p.CreatedBy, &p.CreatedByUserID, &p.Reviewer,
		&p.ReviewComment, &createdAt, &reviewedAt); err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(filesJSON), &p.Files); err != nil || p.Files == nil {
		p.Files = []autofix.FileChange{}
	}
	if err := json.Unmarshal([]byte(verificationJSON), &p.Verification); err != nil {
		p.Verification = autofix.Verification{Status: p.VerificationStatus}
	}
	if p.Verification.Tests == nil {
		p.Verification.Tests = []autofix.TestResult{}
	}
	if p.Verification.Status == "" {
		p.Verification.Status = p.VerificationStatus
	}
	p.CreatedAt = parseDBTime(createdAt)
	if reviewedAt.Valid && strings.TrimSpace(reviewedAt.String) != "" {
		t := parseDBTime(reviewedAt.String)
		if !t.IsZero() {
			p.ReviewedAt = &t
		}
	}
	return &p, nil
}

func validFixProposalStatus(status string) bool {
	switch status {
	case FixProposalStatusPending, FixProposalStatusApproved, FixProposalStatusRejected:
		return true
	default:
		return false
	}
}

func boundText(s string, max int) string {
	if len(s) <= max {
		return s
	}
	// Trim to a valid UTF-8 prefix no longer than max bytes.
	b := []byte(s[:max])
	for len(b) > 0 && b[len(b)-1]&0xC0 == 0x80 {
		b = b[:len(b)-1]
	}
	return string(b)
}
