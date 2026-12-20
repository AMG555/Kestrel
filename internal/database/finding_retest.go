package database

import (
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

// FindingRetestOutcomes is the closed vocabulary of automated retest outcomes.
var FindingRetestOutcomes = []string{"still_reproducible", "fixed", "cannot_confirm"}

// FindingRetest is one persisted retest event for a finding. It records what
// was observed, the operator-supplied conditions and fixed version, the status
// move (if any) and a digest of the finding's original evidence at retest time.
// The finding's evidence, description and report fields are never overwritten
// by a retest; this history sits alongside them.
type FindingRetest struct {
	ID              string    `json:"id"`
	VulnerabilityID string    `json:"vulnerability_id"`
	Outcome         string    `json:"outcome"`
	ExitCode        int       `json:"exit_code"`
	Target          string    `json:"target,omitempty"`
	Conditions      string    `json:"conditions,omitempty"`
	FixedVersion    string    `json:"fixed_version,omitempty"`
	Message         string    `json:"message,omitempty"`
	Output          string    `json:"output,omitempty"`
	StatusBefore    string    `json:"status_before,omitempty"`
	StatusAfter     string    `json:"status_after,omitempty"`
	StatusChanged   bool      `json:"status_changed"`
	EvidenceSHA256  string    `json:"evidence_sha256,omitempty"`
	ActorUserID     string    `json:"actor_user_id,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
}

func isValidRetestOutcome(outcome string) bool {
	switch outcome {
	case "still_reproducible", "fixed", "cannot_confirm":
		return true
	default:
		return false
	}
}

// SaveFindingRetest persists a retest history record after validating its
// outcome against the closed vocabulary and bounding stored text.
func (db *DB) SaveFindingRetest(r *FindingRetest) (*FindingRetest, error) {
	if r == nil {
		return nil, fmt.Errorf("retest is nil")
	}
	r.VulnerabilityID = strings.TrimSpace(r.VulnerabilityID)
	if r.VulnerabilityID == "" {
		return nil, fmt.Errorf("retest requires a vulnerability id")
	}
	r.Outcome = strings.ToLower(strings.TrimSpace(r.Outcome))
	if !isValidRetestOutcome(r.Outcome) {
		return nil, fmt.Errorf("invalid retest outcome %q (want %s)", r.Outcome, strings.Join(FindingRetestOutcomes, ", "))
	}
	if len(r.Conditions) > 500 {
		return nil, fmt.Errorf("retest conditions exceed 500 characters")
	}
	if len(r.FixedVersion) > 200 {
		return nil, fmt.Errorf("fixed version exceeds 200 characters")
	}
	r.Conditions = strings.TrimSpace(r.Conditions)
	r.FixedVersion = strings.TrimSpace(r.FixedVersion)
	r.Target = strings.TrimSpace(r.Target)
	r.Message = strings.TrimSpace(r.Message)
	r.EvidenceSHA256 = strings.TrimSpace(r.EvidenceSHA256)
	r.ActorUserID = strings.TrimSpace(r.ActorUserID)
	// The verification output is useful history but should not let one run
	// bloat the row without bound; the handler also clips it before storing.
	const maxStoredRetestOutput = 65536
	if len(r.Output) > maxStoredRetestOutput {
		r.Output = r.Output[:maxStoredRetestOutput] + "\n[output truncated for storage]"
	}
	if r.ID == "" {
		r.ID = uuid.NewString()
	}
	if r.CreatedAt.IsZero() {
		r.CreatedAt = time.Now().UTC()
	}

	if _, err := db.Exec(
		`INSERT INTO finding_retests (
			id, vulnerability_id, outcome, exit_code, target, conditions, fixed_version,
			message, output, status_before, status_after, status_changed,
			evidence_sha256, actor_user_id, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.ID, r.VulnerabilityID, r.Outcome, r.ExitCode, r.Target, r.Conditions, r.FixedVersion,
		r.Message, r.Output, r.StatusBefore, r.StatusAfter, boolToInt(r.StatusChanged),
		r.EvidenceSHA256, r.ActorUserID, r.CreatedAt,
	); err != nil {
		return nil, fmt.Errorf("save finding retest failed: %w", err)
	}
	return r, nil
}

// ListFindingRetests returns the retest history for a finding, newest first.
func (db *DB) ListFindingRetests(vulnerabilityID string) ([]*FindingRetest, error) {
	vulnerabilityID = strings.TrimSpace(vulnerabilityID)
	if vulnerabilityID == "" {
		return nil, fmt.Errorf("vulnerability id is required")
	}
	rows, err := db.Query(
		`SELECT id, vulnerability_id, outcome, exit_code, target, conditions, fixed_version,
		        message, output, status_before, status_after, status_changed,
		        evidence_sha256, actor_user_id, created_at
		 FROM finding_retests WHERE vulnerability_id = ? ORDER BY created_at DESC, id DESC LIMIT 200`,
		vulnerabilityID,
	)
	if err != nil {
		return nil, fmt.Errorf("list finding retests failed: %w", err)
	}
	defer rows.Close()

	out := make([]*FindingRetest, 0)
	for rows.Next() {
		var r FindingRetest
		var changed int
		if err := rows.Scan(
			&r.ID, &r.VulnerabilityID, &r.Outcome, &r.ExitCode, &r.Target, &r.Conditions, &r.FixedVersion,
			&r.Message, &r.Output, &r.StatusBefore, &r.StatusAfter, &changed,
			&r.EvidenceSHA256, &r.ActorUserID, &r.CreatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan finding retest failed: %w", err)
		}
		r.StatusChanged = changed != 0
		out = append(out, &r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate finding retests failed: %w", err)
	}
	return out, nil
}

// AppendVulnerabilityRetestNote appends a dated retest note to the finding
// without touching its evidence, description, reproduction steps or report
// fields.
func (db *DB) AppendVulnerabilityRetestNote(vulnerabilityID, note string) error {
	vulnerabilityID = strings.TrimSpace(vulnerabilityID)
	note = strings.TrimSpace(note)
	if vulnerabilityID == "" || note == "" {
		return nil
	}
	if len(note) > 2000 {
		note = note[:2000]
	}
	_, err := db.Exec(
		`UPDATE vulnerabilities
		 SET retest_notes = CASE
		       WHEN COALESCE(retest_notes, '') = '' THEN ?
		       ELSE retest_notes || char(10) || ?
		     END,
		     updated_at = ?
		 WHERE id = ?`,
		note, note, time.Now().UTC(), vulnerabilityID,
	)
	if err != nil {
		return fmt.Errorf("append retest note failed: %w", err)
	}
	return nil
}
