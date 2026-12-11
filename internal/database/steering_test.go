package database

import (
	"path/filepath"
	"testing"

	"kestrel/internal/steering"

	"go.uber.org/zap"
)

func newSteeringTestDB(t *testing.T) *DB {
	t.Helper()
	db, err := NewDB(filepath.Join(t.TempDir(), "steering.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func TestEnqueueAndClaimSteeringDirectives(t *testing.T) {
	db := newSteeringTestDB(t)
	first, err := db.EnqueueSteeringDirective(&steering.Directive{
		ConversationID: "run-1",
		ProjectID:      "proj-1",
		Kind:           steering.KindFocus,
		Target:         "auth flow",
		Text:           "prioritize login",
		Actor:          "alice",
	})
	if err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	if first.ID == "" || first.Status != steering.StatusPending || first.CreatedAt.IsZero() {
		t.Fatalf("stamped directive = %+v", first)
	}
	second, err := db.EnqueueSteeringDirective(&steering.Directive{
		ConversationID: "run-1",
		Kind:           steering.KindExclude,
		Target:         "/admin brute force",
	})
	if err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	if second.Actor != "operator" {
		t.Fatalf("default actor not applied: %+v", second)
	}

	pending, err := db.ListSteeringDirectives("run-1", false, 0)
	if err != nil || len(pending) != 2 {
		t.Fatalf("list pending = %d err=%v", len(pending), err)
	}
	if pending[0].ID != first.ID || pending[1].ID != second.ID {
		t.Fatalf("ordering = %s, %s", pending[0].ID, pending[1].ID)
	}

	claimed, err := db.ClaimPendingSteeringDirectives("run-1", 0)
	if err != nil || len(claimed) != 2 {
		t.Fatalf("claim = %d err=%v", len(claimed), err)
	}
	for _, d := range claimed {
		if d.Status != steering.StatusDelivered || d.DeliveredAt.IsZero() {
			t.Fatalf("claimed directive not marked delivered: %+v", d)
		}
	}

	// A second claim returns nothing: the queue was drained.
	again, err := db.ClaimPendingSteeringDirectives("run-1", 0)
	if err != nil || len(again) != 0 {
		t.Fatalf("second claim = %d err=%v", len(again), err)
	}
	// The delivered directives are still on record when asked for.
	all, err := db.ListSteeringDirectives("run-1", true, 0)
	if err != nil || len(all) != 2 {
		t.Fatalf("list all = %d err=%v", len(all), err)
	}
}

func TestEnqueueSteeringDirectiveRejectsInvalid(t *testing.T) {
	db := newSteeringTestDB(t)
	if _, err := db.EnqueueSteeringDirective(nil); err == nil {
		t.Fatal("nil directive should be rejected")
	}
	if _, err := db.EnqueueSteeringDirective(&steering.Directive{ConversationID: "run", Kind: steering.KindFocus}); err == nil {
		t.Fatal("focus without a target should be rejected")
	}
	if _, err := db.EnqueueSteeringDirective(&steering.Directive{ConversationID: "run", Kind: "allow", Target: "x"}); err == nil {
		t.Fatal("an unknown kind should be rejected")
	}
}

func TestSteeringDirectivesAreConversationScoped(t *testing.T) {
	db := newSteeringTestDB(t)
	if _, err := db.EnqueueSteeringDirective(&steering.Directive{ConversationID: "a", Kind: steering.KindNote, Text: "a"}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.EnqueueSteeringDirective(&steering.Directive{ConversationID: "b", Kind: steering.KindNote, Text: "b"}); err != nil {
		t.Fatal(err)
	}
	got, err := db.ListSteeringDirectives("a", false, 0)
	if err != nil || len(got) != 1 || got[0].Text != "a" {
		t.Fatalf("list a = %+v err=%v", got, err)
	}
	if _, err := db.ListSteeringDirectives("", false, 0); err == nil {
		t.Fatal("listing without a conversation should fail")
	}

	removed, err := db.DeleteSteeringDirectives("a")
	if err != nil || removed != 1 {
		t.Fatalf("delete = %d err=%v", removed, err)
	}
	if after, _ := db.ListSteeringDirectives("b", true, 0); len(after) != 1 {
		t.Fatalf("deleting a removed b: %+v", after)
	}
	if removed, _ := db.DeleteSteeringDirectives("a"); removed != 0 {
		t.Fatalf("deleting an empty conversation removed %d", removed)
	}
}
