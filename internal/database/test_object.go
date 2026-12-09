package database

import (
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

// TestObjectStatus is the lifecycle of a stateful object an engagement created
// on a target (an account, an uploaded file, a cloud resource, a listener ...).
type TestObjectStatus string

const (
	// TestObjectStatusActive means the object was created and is not known to be gone.
	TestObjectStatusActive TestObjectStatus = "active"
	// TestObjectStatusCleaned means the operator/agent removed it and confirmed teardown.
	TestObjectStatusCleaned TestObjectStatus = "cleaned"
	// TestObjectStatusFailed means teardown was attempted but did not succeed.
	TestObjectStatusFailed TestObjectStatus = "failed"
	// TestObjectStatusAbandoned means it was intentionally left in place (documented, not a failure).
	TestObjectStatusAbandoned TestObjectStatus = "abandoned"
)

// TestObjectKinds is the closed vocabulary of object classes a test may create.
// The registry is deliberately small and stable so reports and audits can rely
// on it; an unrecognised value normalises to TestObjectKindOther.
var TestObjectKinds = []string{
	"account",
	"file",
	"cloud_resource",
	"network_listener",
	"database_record",
	"dns_record",
	"secret",
	"container",
	"other",
}

// TestObjectKindOther is the fallback class for anything outside the vocabulary.
const TestObjectKindOther = "other"

// NormalizeTestObjectKind maps free text onto the closed kind vocabulary.
func NormalizeTestObjectKind(kind string) string {
	k := strings.ToLower(strings.TrimSpace(kind))
	k = strings.ReplaceAll(k, "-", "_")
	k = strings.ReplaceAll(k, " ", "_")
	for _, known := range TestObjectKinds {
		if k == known {
			return known
		}
	}
	if k == "" {
		return ""
	}
	return TestObjectKindOther
}

// NormalizeTestObjectStatus maps free text onto the closed status vocabulary;
// unknown values normalise to active (the safe assumption: it may still exist).
func NormalizeTestObjectStatus(status string) TestObjectStatus {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case string(TestObjectStatusCleaned), "removed", "deleted", "cleaned_up":
		return TestObjectStatusCleaned
	case string(TestObjectStatusFailed), "cleanup_failed", "error":
		return TestObjectStatusFailed
	case string(TestObjectStatusAbandoned), "left_in_place", "intentional":
		return TestObjectStatusAbandoned
	default:
		return TestObjectStatusActive
	}
}

// TestObject is one stateful object created on a target during an engagement. It
// is the audit counterpart to the task-scoped cleanup registry: the registry
// guarantees a best-effort undo, this records for the report exactly what was
// created and whether it is known to be gone.
type TestObject struct {
	ID             string           `json:"id"`
	ConversationID string           `json:"conversation_id,omitempty"`
	ProjectID      string           `json:"project_id,omitempty"`
	Kind           string           `json:"kind"`
	Identifier     string           `json:"identifier"`
	Description    string           `json:"description,omitempty"`
	CleanupHint    string           `json:"cleanup_hint,omitempty"`
	Status         TestObjectStatus `json:"status"`
	CreatedAt      time.Time        `json:"created_at"`
	CleanedAt      *time.Time       `json:"cleaned_at,omitempty"`
}

const maxTestObjectFieldRunes = 2000

func sanitizeTestObjectField(s string) string {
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
	if runes := []rune(s); len(runes) > maxTestObjectFieldRunes {
		s = strings.TrimSpace(string(runes[:maxTestObjectFieldRunes])) + "…"
	}
	return s
}

// RecordTestObject persists one registry entry. An entry with no identifier is
// rejected: an object you cannot name cannot be cleaned or audited. Status
// defaults to active, and cleaned_at is cleared unless the status is cleaned.
func (db *DB) RecordTestObject(o *TestObject) (*TestObject, error) {
	if o == nil {
		return nil, fmt.Errorf("test object is nil")
	}
	o.Identifier = sanitizeTestObjectField(o.Identifier)
	if o.Identifier == "" {
		return nil, fmt.Errorf("test object requires an identifier")
	}
	o.Kind = NormalizeTestObjectKind(o.Kind)
	if o.Kind == "" {
		o.Kind = TestObjectKindOther
	}
	o.Description = sanitizeTestObjectField(o.Description)
	o.CleanupHint = sanitizeTestObjectField(o.CleanupHint)
	if o.Status == "" {
		o.Status = TestObjectStatusActive
	} else {
		o.Status = NormalizeTestObjectStatus(string(o.Status))
	}
	if o.Status != TestObjectStatusCleaned {
		o.CleanedAt = nil
	}
	if o.ID == "" {
		o.ID = uuid.NewString()
	}
	if o.CreatedAt.IsZero() {
		o.CreatedAt = time.Now().UTC()
	}

	if _, err := db.Exec(
		`INSERT INTO test_objects
			(id, conversation_id, project_id, kind, identifier, description, cleanup_hint, status, created_at, cleaned_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		o.ID, nullIfEmpty(o.ConversationID), nullIfEmpty(o.ProjectID), o.Kind, o.Identifier,
		o.Description, o.CleanupHint, string(o.Status), o.CreatedAt, nullIfNilTime(o.CleanedAt),
	); err != nil {
		return nil, fmt.Errorf("insert test object failed: %w", err)
	}
	return o, nil
}

// nullIfNilTime converts an optional time to a driver-friendly argument.
func nullIfNilTime(t *time.Time) interface{} {
	if t == nil || t.IsZero() {
		return nil
	}
	return *t
}

// TestObjectFilter scopes a registry query. Empty fields are ignored.
type TestObjectFilter struct {
	ProjectID      string
	ConversationID string
	Status         TestObjectStatus
}

// ListTestObjects returns registry entries newest-first.
func (db *DB) ListTestObjects(filter TestObjectFilter, limit, offset int) ([]*TestObject, error) {
	if limit <= 0 {
		limit = 200
	}
	if limit > 1000 {
		limit = 1000
	}
	if offset < 0 {
		offset = 0
	}

	query := `SELECT id, COALESCE(conversation_id,''), COALESCE(project_id,''), kind, identifier,
	                 description, cleanup_hint, status, created_at, cleaned_at
	            FROM test_objects WHERE 1=1`
	var args []interface{}
	if v := strings.TrimSpace(filter.ProjectID); v != "" {
		query += " AND project_id = ?"
		args = append(args, v)
	}
	if v := strings.TrimSpace(filter.ConversationID); v != "" {
		query += " AND conversation_id = ?"
		args = append(args, v)
	}
	if v := strings.TrimSpace(string(filter.Status)); v != "" {
		query += " AND status = ?"
		args = append(args, v)
	}
	query += " ORDER BY created_at DESC LIMIT ? OFFSET ?"
	args = append(args, limit, offset)

	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("list test objects failed: %w", err)
	}
	defer rows.Close()

	out := make([]*TestObject, 0)
	for rows.Next() {
		var o TestObject
		var status string
		var cleanedAt *time.Time
		if err := rows.Scan(&o.ID, &o.ConversationID, &o.ProjectID, &o.Kind, &o.Identifier,
			&o.Description, &o.CleanupHint, &status, &o.CreatedAt, &cleanedAt); err != nil {
			return nil, fmt.Errorf("scan test object failed: %w", err)
		}
		o.Status = TestObjectStatus(status)
		o.CleanedAt = cleanedAt
		out = append(out, &o)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate test objects failed: %w", err)
	}
	return out, nil
}

// CountTestObjects counts registry entries matching the filter.
func (db *DB) CountTestObjects(filter TestObjectFilter) (int, error) {
	query := `SELECT COUNT(*) FROM test_objects WHERE 1=1`
	var args []interface{}
	if v := strings.TrimSpace(filter.ProjectID); v != "" {
		query += " AND project_id = ?"
		args = append(args, v)
	}
	if v := strings.TrimSpace(filter.ConversationID); v != "" {
		query += " AND conversation_id = ?"
		args = append(args, v)
	}
	if v := strings.TrimSpace(string(filter.Status)); v != "" {
		query += " AND status = ?"
		args = append(args, v)
	}
	var count int
	if err := db.QueryRow(query, args...).Scan(&count); err != nil {
		return 0, fmt.Errorf("count test objects failed: %w", err)
	}
	return count, nil
}

// SetTestObjectStatus moves one registry entry to a new lifecycle status and
// stamps cleaned_at for a cleaned transition. It returns an error if the id is
// unknown so a caller can tell "already cleaned" from "never registered".
func (db *DB) SetTestObjectStatus(id string, status TestObjectStatus, now time.Time) (*TestObject, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, fmt.Errorf("test object id is required")
	}
	status = NormalizeTestObjectStatus(string(status))
	if now.IsZero() {
		now = time.Now().UTC()
	}
	var cleanedAt interface{}
	if status == TestObjectStatusCleaned {
		cleanedAt = now
	}
	res, err := db.Exec(
		`UPDATE test_objects SET status = ?, cleaned_at = ? WHERE id = ?`,
		string(status), cleanedAt, id,
	)
	if err != nil {
		return nil, fmt.Errorf("update test object failed: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, fmt.Errorf("test object %s not found", id)
	}
	return db.GetTestObject(id)
}

// GetTestObject returns one entry by id, or an error when it does not exist.
func (db *DB) GetTestObject(id string) (*TestObject, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, fmt.Errorf("test object id is required")
	}
	var o TestObject
	var status string
	var cleanedAt *time.Time
	err := db.QueryRow(
		`SELECT id, COALESCE(conversation_id,''), COALESCE(project_id,''), kind, identifier,
		        description, cleanup_hint, status, created_at, cleaned_at
		   FROM test_objects WHERE id = ?`, id,
	).Scan(&o.ID, &o.ConversationID, &o.ProjectID, &o.Kind, &o.Identifier,
		&o.Description, &o.CleanupHint, &status, &o.CreatedAt, &cleanedAt)
	if err != nil {
		return nil, fmt.Errorf("get test object failed: %w", err)
	}
	o.Status = TestObjectStatus(status)
	o.CleanedAt = cleanedAt
	return &o, nil
}
