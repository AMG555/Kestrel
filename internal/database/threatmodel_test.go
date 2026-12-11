package database

import (
	"path/filepath"
	"testing"

	"kestrel/internal/threatmodel"

	"go.uber.org/zap"
)

func newThreatModelTestDB(t *testing.T) *DB {
	t.Helper()
	db, err := NewDB(filepath.Join(t.TempDir(), "threatmodels.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func TestThreatModelUpsertGetVersioning(t *testing.T) {
	db := newThreatModelTestDB(t)
	proj, err := db.CreateProject(&Project{Name: "Threat"})
	if err != nil {
		t.Fatal(err)
	}

	created, err := db.UpsertThreatModel(&threatmodel.Model{
		ProjectID: proj.ID,
		Target:    "https://app.example.test/",
		Summary:   "Customer portal",
		Threats:   []threatmodel.Threat{{Title: "Weak TLS", Likelihood: "high", Impact: "medium"}},
	})
	if err != nil {
		t.Fatalf("upsert: %v", err)
	}
	if created.Version != 1 || created.Identity != "app.example.test" {
		t.Fatalf("unexpected created model: %+v", created)
	}
	if created.CreatedAt.IsZero() || created.UpdatedAt.IsZero() {
		t.Fatalf("timestamps not stamped: %+v", created)
	}

	// A subsequent naming of the same host (different scheme/path) updates the
	// same row and bumps the version, preserving the creation time.
	updated, err := db.UpsertThreatModel(&threatmodel.Model{
		ProjectID: proj.ID,
		Target:    "http://app.example.test/login",
		Summary:   "Customer portal (revised)",
	})
	if err != nil {
		t.Fatalf("re-upsert: %v", err)
	}
	if updated.Identity != "app.example.test" {
		t.Fatalf("identity drift: %q", updated.Identity)
	}
	if updated.Version != 2 {
		t.Fatalf("version = %d, want 2", updated.Version)
	}
	if !updated.CreatedAt.Equal(created.CreatedAt) {
		t.Fatalf("creation time was not preserved: %v vs %v", updated.CreatedAt, created.CreatedAt)
	}

	got, err := db.GetThreatModel(proj.ID, "app.example.test")
	if err != nil || got == nil {
		t.Fatalf("get: model=%+v err=%v", got, err)
	}
	if got.Summary != "Customer portal (revised)" || got.Version != 2 {
		t.Fatalf("stored model = %+v", got)
	}
	if len(got.Threats) != 0 {
		t.Fatalf("replacing a model should not keep the old threats: %+v", got.Threats)
	}

	// Unknown identity is a nil, not an error.
	if missing, err := db.GetThreatModel(proj.ID, "nope.example.test"); err != nil || missing != nil {
		t.Fatalf("missing lookup = %+v err=%v", missing, err)
	}
}

func TestThreatModelRejectsInvalidAndIsolatesProjects(t *testing.T) {
	db := newThreatModelTestDB(t)
	projA, _ := db.CreateProject(&Project{Name: "A"})
	projB, _ := db.CreateProject(&Project{Name: "B"})

	if _, err := db.UpsertThreatModel(&threatmodel.Model{ProjectID: projA.ID, Target: "app.example.test"}); err == nil {
		t.Fatal("a model without a summary should be rejected")
	}
	if _, err := db.UpsertThreatModel(&threatmodel.Model{Target: "app.example.test", Summary: "x"}); err == nil {
		t.Fatal("a model without a project should be rejected")
	}

	if _, err := db.UpsertThreatModel(&threatmodel.Model{ProjectID: projA.ID, Target: "app.example.test", Summary: "A model"}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.UpsertThreatModel(&threatmodel.Model{ProjectID: projB.ID, Target: "https://app.example.test", Summary: "B model"}); err != nil {
		t.Fatal(err)
	}

	gotA, _ := db.GetThreatModel(projA.ID, "app.example.test")
	gotB, _ := db.GetThreatModel(projB.ID, "app.example.test")
	if gotA == nil || gotB == nil || gotA.Summary == gotB.Summary {
		t.Fatalf("same identity in two projects should be independent: A=%+v B=%+v", gotA, gotB)
	}

	listA, err := db.ListThreatModels(projA.ID)
	if err != nil || len(listA) != 1 {
		t.Fatalf("list A = %+v err=%v", listA, err)
	}

	removed, err := db.DeleteThreatModel(projA.ID, "app.example.test")
	if err != nil || !removed {
		t.Fatalf("delete = %v err=%v", removed, err)
	}
	if again, _ := db.DeleteThreatModel(projA.ID, "app.example.test"); again {
		t.Fatal("deleting a missing model should report no removal")
	}
	if after, _ := db.GetThreatModel(projA.ID, "app.example.test"); after != nil {
		t.Fatalf("model was not deleted: %+v", after)
	}
	if b, _ := db.GetThreatModel(projB.ID, "app.example.test"); b == nil {
		t.Fatal("deleting from project A removed project B's model")
	}
}
