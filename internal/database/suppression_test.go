package database

import (
	"path/filepath"
	"testing"

	"go.uber.org/zap"
)

func newSuppressionTestDB(t *testing.T) *DB {
	t.Helper()
	db, err := NewDB(filepath.Join(t.TempDir(), "suppressions.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestSuppressFinding_UpsertAndMap(t *testing.T) {
	db := newSuppressionTestDB(t)

	if _, err := db.SuppressFinding(&FindingSuppression{Fingerprint: "fp-1", ProjectID: "p1", Reason: "known FP", Actor: "analyst"}); err != nil {
		t.Fatalf("suppress: %v", err)
	}
	// Re-suppressing updates rather than duplicates.
	if _, err := db.SuppressFinding(&FindingSuppression{Fingerprint: "fp-1", ProjectID: "p1", Reason: "confirmed FP"}); err != nil {
		t.Fatalf("re-suppress: %v", err)
	}
	list, err := db.ListSuppressions("p1")
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(list) != 1 {
		t.Fatalf("expected 1 suppression after upsert, got %d", len(list))
	}
	if list[0].Reason != "confirmed FP" {
		t.Fatalf("reason = %q, want updated", list[0].Reason)
	}

	m, err := db.SuppressionMap("p1")
	if err != nil {
		t.Fatalf("map: %v", err)
	}
	if m["fp-1"] != "confirmed FP" {
		t.Fatalf("map = %v", m)
	}
}

func TestSuppressFinding_RequiresFingerprint(t *testing.T) {
	db := newSuppressionTestDB(t)
	if _, err := db.SuppressFinding(&FindingSuppression{ProjectID: "p1"}); err == nil {
		t.Fatalf("expected error for missing fingerprint")
	}
	if _, err := db.SuppressFinding(nil); err == nil {
		t.Fatalf("expected error for nil suppression")
	}
}

func TestUnsuppressFinding(t *testing.T) {
	db := newSuppressionTestDB(t)
	if _, err := db.SuppressFinding(&FindingSuppression{Fingerprint: "fp-1", ProjectID: "p1"}); err != nil {
		t.Fatal(err)
	}
	removed, err := db.UnsuppressFinding("fp-1", "p1")
	if err != nil {
		t.Fatalf("unsuppress: %v", err)
	}
	if !removed {
		t.Fatalf("expected a row to be removed")
	}
	removed, err = db.UnsuppressFinding("fp-1", "p1")
	if err != nil {
		t.Fatal(err)
	}
	if removed {
		t.Fatalf("second unsuppress should remove nothing")
	}
}

func TestSuppression_ProjectScoped(t *testing.T) {
	db := newSuppressionTestDB(t)
	if _, err := db.SuppressFinding(&FindingSuppression{Fingerprint: "fp-1", ProjectID: "p1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SuppressFinding(&FindingSuppression{Fingerprint: "fp-1", ProjectID: "p2"}); err != nil {
		t.Fatal(err)
	}
	m1, _ := db.SuppressionMap("p1")
	m2, _ := db.SuppressionMap("p2")
	if len(m1) != 1 || len(m2) != 1 {
		t.Fatalf("project scoping broken: p1=%v p2=%v", m1, m2)
	}
}
