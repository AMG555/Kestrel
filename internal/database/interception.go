package database

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"kestrel/internal/interception"
)

// HitlTurboState is the persisted per-conversation turbo approval toggle. A
// row with enabled=0 (or an expiry in the past) is inactive; Effective is the
// read-time decision and is never stored. Turbo is only an exception for calls
// that already required HITL approval and is further restricted by the handler
// to configured environments and non-dangerous tools.
type HitlTurboState struct {
	ConversationID string     `json:"conversationId"`
	Enabled        bool       `json:"enabled"`
	Effective      bool       `json:"effective"`
	TTLSeconds     int        `json:"ttlSeconds"`
	ActivatedBy    string     `json:"activatedBy,omitempty"`
	ActivatedAt    *time.Time `json:"activatedAt,omitempty"`
	ExpiresAt      *time.Time `json:"expiresAt,omitempty"`
	UpdatedAt      time.Time  `json:"updatedAt"`
}

// ProjectScopeGate is the persisted per-project target-scope gate toggle. When
// enabled, HITL-evaluated tool calls whose extracted targets are missing or
// outside the project's scope_json are denied fail-closed.
type ProjectScopeGate struct {
	ProjectID string    `json:"projectId"`
	Enabled   bool      `json:"enabled"`
	UpdatedBy string    `json:"updatedBy,omitempty"`
	UpdatedAt time.Time `json:"updatedAt"`
}

func normalizeInterceptionStateTime(now time.Time) time.Time {
	if now.IsZero() {
		return time.Now().UTC()
	}
	return now.UTC()
}

// SetHitlTurboState persists the per-conversation turbo toggle with a bounded
// TTL and the actor who flipped it. Enabling requires a positive TTL no larger
// than the hard bound; disabling clears the expiry while retaining the last
// actor and timestamp for audit. The returned state is the effective state at
// now.
func (db *DB) SetHitlTurboState(conversationID string, enabled bool, ttlSeconds int, actor string, now time.Time) (*HitlTurboState, error) {
	if db == nil || db.DB == nil {
		return nil, fmt.Errorf("database unavailable")
	}
	conversationID = strings.TrimSpace(conversationID)
	if conversationID == "" {
		return nil, fmt.Errorf("conversation id is required")
	}
	actor = strings.TrimSpace(actor)
	if len([]rune(actor)) > 128 {
		actor = string([]rune(actor)[:128])
	}
	now = normalizeInterceptionStateTime(now)
	var expiresAt interface{}
	activatedAt := now
	if enabled {
		if ttlSeconds <= 0 {
			return nil, fmt.Errorf("ttl_seconds must be positive when enabling turbo")
		}
		if ttlSeconds > interception.HardTurboTTLSeconds {
			return nil, fmt.Errorf("ttl_seconds must not exceed %d", interception.HardTurboTTLSeconds)
		}
		expiresAt = now.Add(time.Duration(ttlSeconds) * time.Second)
	} else {
		ttlSeconds = 0
		expiresAt = nil
		activatedAt = time.Time{}
	}
	if _, err := db.Exec(`INSERT INTO hitl_turbo_states
		(conversation_id, enabled, ttl_seconds, activated_by, activated_at, expires_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(conversation_id) DO UPDATE SET
		enabled=excluded.enabled,
		ttl_seconds=excluded.ttl_seconds,
		activated_by=excluded.activated_by,
		activated_at=CASE WHEN excluded.enabled = 1 THEN excluded.activated_at ELSE hitl_turbo_states.activated_at END,
		expires_at=excluded.expires_at,
		updated_at=excluded.updated_at`,
		conversationID, boolToInt(enabled), ttlSeconds, actor, nullableStateTime(enabled, activatedAt), expiresAt, now); err != nil {
		return nil, fmt.Errorf("save hitl turbo state failed: %w", err)
	}
	return db.GetHitlTurboState(conversationID, now)
}

func nullableStateTime(valid bool, t time.Time) interface{} {
	if !valid || t.IsZero() {
		return nil
	}
	return t
}

// GetHitlTurboState returns the persisted turbo row for a conversation, or
// (nil, nil) when none exists. Effective is false when disabled or expired at
// now. Expiry is evaluated at read time so an idle conversation can never keep
// an expired exception alive.
func (db *DB) GetHitlTurboState(conversationID string, now time.Time) (*HitlTurboState, error) {
	if db == nil || db.DB == nil {
		return nil, fmt.Errorf("database unavailable")
	}
	conversationID = strings.TrimSpace(conversationID)
	if conversationID == "" {
		return nil, fmt.Errorf("conversation id is required")
	}
	now = normalizeInterceptionStateTime(now)
	var state HitlTurboState
	var enabled int
	var activatedAt, expiresAt sql.NullString
	var updatedAt string
	err := db.QueryRow(`SELECT conversation_id, enabled, ttl_seconds, COALESCE(activated_by,''), activated_at, expires_at, updated_at
		FROM hitl_turbo_states WHERE conversation_id = ?`, conversationID).
		Scan(&state.ConversationID, &enabled, &state.TTLSeconds, &state.ActivatedBy, &activatedAt, &expiresAt, &updatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("load hitl turbo state failed: %w", err)
	}
	state.Enabled = enabled == 1
	if activatedAt.Valid && strings.TrimSpace(activatedAt.String) != "" {
		t := parseDBTime(activatedAt.String)
		if !t.IsZero() {
			state.ActivatedAt = &t
		}
	}
	if expiresAt.Valid && strings.TrimSpace(expiresAt.String) != "" {
		t := parseDBTime(expiresAt.String)
		if !t.IsZero() {
			state.ExpiresAt = &t
		}
	}
	state.UpdatedAt = parseDBTime(updatedAt)
	state.Effective = state.Enabled && state.ExpiresAt != nil && now.Before(*state.ExpiresAt)
	return &state, nil
}

// ClearHitlTurboState removes the persisted toggle for a conversation.
func (db *DB) ClearHitlTurboState(conversationID string) error {
	if db == nil || db.DB == nil {
		return fmt.Errorf("database unavailable")
	}
	conversationID = strings.TrimSpace(conversationID)
	if conversationID == "" {
		return fmt.Errorf("conversation id is required")
	}
	if _, err := db.Exec(`DELETE FROM hitl_turbo_states WHERE conversation_id = ?`, conversationID); err != nil {
		return fmt.Errorf("clear hitl turbo state failed: %w", err)
	}
	return nil
}

// ClearExpiredHitlTurboStates deletes enabled rows whose expiry is at or before
// now, used by periodic maintenance and tests. Expired rows are already
// ineffective at read time.
func (db *DB) ClearExpiredHitlTurboStates(now time.Time) (int64, error) {
	if db == nil || db.DB == nil {
		return 0, fmt.Errorf("database unavailable")
	}
	now = normalizeInterceptionStateTime(now)
	res, err := db.Exec(`DELETE FROM hitl_turbo_states WHERE enabled = 1 AND expires_at IS NOT NULL AND expires_at <= ?`, now)
	if err != nil {
		return 0, fmt.Errorf("clear expired hitl turbo states failed: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// SetProjectScopeGate persists the per-project scope-gate toggle and actor.
func (db *DB) SetProjectScopeGate(projectID string, enabled bool, actor string, now time.Time) (*ProjectScopeGate, error) {
	if db == nil || db.DB == nil {
		return nil, fmt.Errorf("database unavailable")
	}
	projectID = strings.TrimSpace(projectID)
	if projectID == "" {
		return nil, fmt.Errorf("project id is required")
	}
	actor = strings.TrimSpace(actor)
	if len([]rune(actor)) > 128 {
		actor = string([]rune(actor)[:128])
	}
	now = normalizeInterceptionStateTime(now)
	if _, err := db.Exec(`INSERT INTO project_scope_gates (project_id, enabled, updated_by, updated_at)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(project_id) DO UPDATE SET
		enabled=excluded.enabled, updated_by=excluded.updated_by, updated_at=excluded.updated_at`,
		projectID, boolToInt(enabled), actor, now); err != nil {
		return nil, fmt.Errorf("save project scope gate failed: %w", err)
	}
	return db.GetProjectScopeGate(projectID)
}

// GetProjectScopeGate returns the persisted gate for a project, defaulting to
// disabled when no row exists. It never reports true for an unknown project.
func (db *DB) GetProjectScopeGate(projectID string) (*ProjectScopeGate, error) {
	if db == nil || db.DB == nil {
		return nil, fmt.Errorf("database unavailable")
	}
	projectID = strings.TrimSpace(projectID)
	if projectID == "" {
		return nil, fmt.Errorf("project id is required")
	}
	gate := &ProjectScopeGate{ProjectID: projectID, Enabled: false}
	var enabled int
	var updatedAt string
	err := db.QueryRow(`SELECT enabled, COALESCE(updated_by,''), updated_at FROM project_scope_gates WHERE project_id = ?`, projectID).
		Scan(&enabled, &gate.UpdatedBy, &updatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return gate, nil
	}
	if err != nil {
		return nil, fmt.Errorf("load project scope gate failed: %w", err)
	}
	gate.Enabled = enabled == 1
	gate.UpdatedAt = parseDBTime(updatedAt)
	return gate, nil
}
