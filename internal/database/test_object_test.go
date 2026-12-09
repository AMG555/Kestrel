package database

import (
	"path/filepath"
	"testing"
	"time"

	"go.uber.org/zap"
)

func newTestObjectDB(t *testing.T) *DB {
	t.Helper()
	db, err := NewDB(filepath.Join(t.TempDir(), "testobjects.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestNormalizeTestObjectKindAndStatus(t *testing.T) {
	kindCases := map[string]string{
		"account":          "account",
		"Cloud-Resource":   "cloud_resource",
		"network listener": "network_listener",
		"bucket":           TestObjectKindOther,
		"":                 "",
	}
	for in, want := range kindCases {
		if got := NormalizeTestObjectKind(in); got != want {
			t.Errorf("NormalizeTestObjectKind(%q) = %q, want %q", in, got, want)
		}
	}

	statusCases := map[string]TestObjectStatus{
		"cleaned":        TestObjectStatusCleaned,
		"removed":        TestObjectStatusCleaned,
		"failed":         TestObjectStatusFailed,
		"abandoned":      TestObjectStatusAbandoned,
		"":               TestObjectStatusActive,
		"who-knows-what": TestObjectStatusActive,
	}
	for in, want := range statusCases {
		if got := NormalizeTestObjectStatus(in); got != want {
			t.Errorf("NormalizeTestObjectStatus(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRecordTestObjectRequiresIdentifier(t *testing.T) {
	db := newTestObjectDB(t)
	if _, err := db.RecordTestObject(&TestObject{Kind: "account"}); err == nil {
		t.Fatal("expected an error when the identifier is empty")
	}
}

func TestRecordTestObjectDefaultsAndUnknownKind(t *testing.T) {
	db := newTestObjectDB(t)

	obj, err := db.RecordTestObject(&TestObject{
		ConversationID: "conv-1",
		ProjectID:      "proj-1",
		Kind:           "bucket", // outside the vocabulary
		Identifier:     "s3://acme-test-scratch",
	})
	if err != nil {
		t.Fatal(err)
	}
	if obj.ID == "" {
		t.Fatal("expected an id to be assigned")
	}
	if obj.Kind != TestObjectKindOther {
		t.Fatalf("unknown kind should normalise to %q, got %q", TestObjectKindOther, obj.Kind)
	}
	if obj.Status != TestObjectStatusActive {
		t.Fatalf("default status should be active, got %q", obj.Status)
	}
	if obj.CreatedAt.IsZero() {
		t.Fatal("expected created_at to be set")
	}
}

func TestSetTestObjectStatusLifecycle(t *testing.T) {
	db := newTestObjectDB(t)
	obj, err := db.RecordTestObject(&TestObject{
		ConversationID: "conv-1",
		Kind:           "account",
		Identifier:     "pentest-runner@example.com",
		CleanupHint:    "DELETE /api/users/runner",
	})
	if err != nil {
		t.Fatal(err)
	}

	cleanedAt := time.Now().UTC()
	updated, err := db.SetTestObjectStatus(obj.ID, TestObjectStatusCleaned, cleanedAt)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Status != TestObjectStatusCleaned {
		t.Fatalf("status = %q, want cleaned", updated.Status)
	}
	if updated.CleanedAt == nil {
		t.Fatal("cleaned status should stamp cleaned_at")
	}

	// Unknown id is a hard error so a caller can distinguish "already gone" from
	// "never registered".
	if _, err := db.SetTestObjectStatus("does-not-exist", TestObjectStatusCleaned, cleanedAt); err == nil {
		t.Fatal("expected an error for an unknown id")
	}

	// Re-activating clears cleaned_at.
	reactivated, err := db.SetTestObjectStatus(obj.ID, TestObjectStatusActive, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if reactivated.CleanedAt != nil {
		t.Fatal("active status should clear cleaned_at")
	}
}

func TestListAndCountTestObjectsFiltering(t *testing.T) {
	db := newTestObjectDB(t)
	seed := []*TestObject{
		{ConversationID: "conv-1", ProjectID: "proj-1", Kind: "account", Identifier: "a"},
		{ConversationID: "conv-1", ProjectID: "proj-1", Kind: "file", Identifier: "b"},
		{ConversationID: "conv-2", ProjectID: "proj-1", Kind: "account", Identifier: "c"},
		{ConversationID: "conv-1", ProjectID: "proj-2", Kind: "secret", Identifier: "d"},
	}
	for _, o := range seed {
		if _, err := db.RecordTestObject(o); err != nil {
			t.Fatal(err)
		}
	}

	proj1, err := db.ListTestObjects(TestObjectFilter{ProjectID: "proj-1"}, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(proj1) != 3 {
		t.Fatalf("proj-1 should have 3 objects, got %d", len(proj1))
	}

	conv1, err := db.ListTestObjects(TestObjectFilter{ProjectID: "proj-1", ConversationID: "conv-1"}, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(conv1) != 2 {
		t.Fatalf("proj-1/conv-1 should have 2 objects, got %d", len(conv1))
	}

	total, err := db.CountTestObjects(TestObjectFilter{ProjectID: "proj-1"})
	if err != nil {
		t.Fatal(err)
	}
	if total != 3 {
		t.Fatalf("count = %d, want 3", total)
	}

	// Status filter after cleaning one.
	if _, err := db.SetTestObjectStatus(proj1[0].ID, TestObjectStatusCleaned, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	active, err := db.CountTestObjects(TestObjectFilter{ProjectID: "proj-1", Status: TestObjectStatusActive})
	if err != nil {
		t.Fatal(err)
	}
	if active != 2 {
		t.Fatalf("active count = %d, want 2", active)
	}
}
