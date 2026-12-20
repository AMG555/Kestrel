package database

import (
	"path/filepath"
	"testing"
	"time"

	"go.uber.org/zap"
)

func newInterceptionDB(t *testing.T) *DB {
	t.Helper()
	db, err := NewDB(filepath.Join(t.TempDir(), "interception.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestHitlTurboStateBoundExpiryAndClear(t *testing.T) {
	db := newInterceptionDB(t)
	base := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	if _, err := db.SetHitlTurboState(" ", true, 60, "alice", base); err == nil {
		t.Fatal("blank conversation id accepted")
	}
	if _, err := db.SetHitlTurboState("conv-1", true, 0, "alice", base); err == nil {
		t.Fatal("zero ttl accepted")
	}
	if _, err := db.SetHitlTurboState("conv-1", true, 86401, "alice", base); err == nil {
		t.Fatal("ttl above hard cap accepted")
	}
	if state, err := db.GetHitlTurboState("conv-1", base); err != nil || state != nil {
		t.Fatalf("missing state = %#v, %v", state, err)
	}

	state, err := db.SetHitlTurboState("conv-1", true, 120, "alice", base)
	if err != nil {
		t.Fatal(err)
	}
	if !state.Enabled || !state.Effective || state.TTLSeconds != 120 || state.ActivatedBy != "alice" {
		t.Fatalf("state = %+v", state)
	}
	if state.ExpiresAt == nil || !state.ExpiresAt.Equal(base.Add(120*time.Second)) {
		t.Fatalf("expiresAt = %v", state.ExpiresAt)
	}
	beforeExpiry, err := db.GetHitlTurboState("conv-1", base.Add(119*time.Second))
	if err != nil || !beforeExpiry.Effective {
		t.Fatalf("before expiry = %+v, %v", beforeExpiry, err)
	}
	atExpiry, err := db.GetHitlTurboState("conv-1", base.Add(120*time.Second))
	if err != nil || atExpiry.Effective || !atExpiry.Enabled {
		t.Fatalf("at expiry = %+v, %v", atExpiry, err)
	}

	// A later toggle from another actor replaces provenance and TTL.
	renewed, err := db.SetHitlTurboState("conv-1", true, 300, "bob", base.Add(10*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if renewed.ActivatedBy != "bob" || renewed.TTLSeconds != 300 || renewed.ExpiresAt == nil ||
		!renewed.ExpiresAt.Equal(base.Add(310*time.Second)) {
		t.Fatalf("renewed = %+v", renewed)
	}

	disabled, err := db.SetHitlTurboState("conv-1", false, 90, "carol", base.Add(20*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if disabled.Enabled || disabled.Effective || disabled.ExpiresAt != nil || disabled.ActivatedBy != "carol" {
		t.Fatalf("disabled = %+v", disabled)
	}

	// Re-enable for expiry cleanup.
	if _, err := db.SetHitlTurboState("conv-1", true, 30, "dave", base); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SetHitlTurboState("conv-2", true, 3600, "dave", base); err != nil {
		t.Fatal(err)
	}
	n, err := db.ClearExpiredHitlTurboStates(base.Add(60 * time.Second))
	if err != nil || n != 1 {
		t.Fatalf("clear expired = %d, %v", n, err)
	}
	if state, _ := db.GetHitlTurboState("conv-1", base.Add(60*time.Second)); state != nil {
		t.Fatalf("expired state survived: %+v", state)
	}
	if state, _ := db.GetHitlTurboState("conv-2", base.Add(60*time.Second)); state == nil || !state.Effective {
		t.Fatalf("unexpired state was removed: %+v", state)
	}
	if err := db.ClearHitlTurboState("conv-2"); err != nil {
		t.Fatal(err)
	}
	if state, err := db.GetHitlTurboState("conv-2", base); err != nil || state != nil {
		t.Fatalf("clear did not remove row: %#v, %v", state, err)
	}
}

func TestHitlTurboStateDeletedWithConversation(t *testing.T) {
	db := newInterceptionDB(t)
	conv, err := db.CreateConversation("turbo cleanup", ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)
	if _, err := db.SetHitlTurboState(conv.ID, true, 60, "alice", base); err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteConversation(conv.ID); err != nil {
		t.Fatal(err)
	}
	state, err := db.GetHitlTurboState(conv.ID, base)
	if err != nil || state != nil {
		t.Fatalf("turbo row survived conversation delete: %#v, %v", state, err)
	}
}

func TestProjectScopeGatePersistsAndDefaultsOff(t *testing.T) {
	db := newInterceptionDB(t)
	project, err := db.CreateProject(&Project{Name: "Scope Project"})
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	gate, err := db.GetProjectScopeGate(project.ID)
	if err != nil || gate.Enabled || gate.ProjectID != project.ID {
		t.Fatalf("default gate = %+v, %v", gate, err)
	}
	if _, err := db.SetProjectScopeGate("", true, "alice", base); err == nil {
		t.Fatal("blank project id accepted")
	}
	updated, err := db.SetProjectScopeGate(project.ID, true, "alice", base)
	if err != nil || !updated.Enabled || updated.UpdatedBy != "alice" || !updated.UpdatedAt.Equal(base) {
		t.Fatalf("enabled gate = %+v, %v", updated, err)
	}
	reloaded, err := db.GetProjectScopeGate(project.ID)
	if err != nil || !reloaded.Enabled || reloaded.UpdatedBy != "alice" {
		t.Fatalf("reloaded gate = %+v, %v", reloaded, err)
	}
	off, err := db.SetProjectScopeGate(project.ID, false, "bob", base.Add(time.Minute))
	if err != nil || off.Enabled || off.UpdatedBy != "bob" {
		t.Fatalf("disabled gate = %+v, %v", off, err)
	}
	if err := db.DeleteProject(project.ID); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM project_scope_gates WHERE project_id = ?`, project.ID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("scope gate survived project delete: count=%d err=%v", count, err)
	}
}
