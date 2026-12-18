package database

import (
	"path/filepath"
	"testing"

	"kestrel/internal/testcoverage"

	"go.uber.org/zap"
)

func newCoverageTestDB(t *testing.T) *DB {
	t.Helper()
	db, err := NewDB(filepath.Join(t.TempDir(), "coverage.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestTestCoverageEntryUpsertUpdateAndList(t *testing.T) {
	db := newCoverageTestDB(t)
	proj, err := db.CreateProject(&Project{Name: "Coverage"})
	if err != nil {
		t.Fatal(err)
	}
	other, err := db.CreateProject(&Project{Name: "Other"})
	if err != nil {
		t.Fatal(err)
	}

	first, err := db.UpsertTestCoverageEntry(&testcoverage.Entry{
		ProjectID: proj.ID, ConversationID: "c1", Surface: "GET /search", RiskArea: "xss", Outcome: "tested", Note: "encoded",
	})
	if err != nil {
		t.Fatal(err)
	}
	if first.ID == "" || first.Provenance != testcoverage.ProvenanceAgentReported || first.RiskArea != "cross_site_scripting" || first.Outcome != testcoverage.OutcomeTestedClean {
		t.Fatalf("saved = %+v", first)
	}
	if _, err := db.UpsertTestCoverageEntry(&testcoverage.Entry{
		ProjectID: other.ID, Surface: "GET /search", RiskArea: "xss", Outcome: "blocked",
	}); err != nil {
		t.Fatal(err)
	}

	updated, err := db.UpsertTestCoverageEntry(&testcoverage.Entry{
		ProjectID: proj.ID, ConversationID: "c2", Surface: "GET /search", RiskArea: "cross_site_scripting",
		Outcome: "finding_recorded", VulnerabilityID: "v1", Note: "reflected in body",
	})
	if err != nil {
		t.Fatal(err)
	}
	if updated.ID != first.ID {
		t.Fatalf("upsert created a new id: %s -> %s", first.ID, updated.ID)
	}
	if !updated.CreatedAt.Equal(first.CreatedAt) {
		t.Fatalf("created_at changed on update: %v -> %v", first.CreatedAt, updated.CreatedAt)
	}
	if updated.Outcome != testcoverage.OutcomeFindingRecorded || updated.VulnerabilityID != "v1" || updated.ConversationID != "c2" {
		t.Fatalf("updated = %+v", updated)
	}

	list, err := db.ListTestCoverageEntries(proj.ID, testcoverage.Filter{})
	if err != nil || len(list) != 1 {
		t.Fatalf("list = %v err=%v", list, err)
	}
	if list[0].ID != first.ID {
		t.Fatalf("listed = %+v", list[0])
	}
	byRisk, err := db.ListTestCoverageEntries(proj.ID, testcoverage.Filter{RiskArea: "xss"})
	if err != nil || len(byRisk) != 1 {
		t.Fatalf("risk filter = %v err=%v", byRisk, err)
	}
	none, err := db.ListTestCoverageEntries(proj.ID, testcoverage.Filter{Outcome: "blocked"})
	if err != nil || len(none) != 0 {
		t.Fatalf("outcome filter = %v err=%v", none, err)
	}

	got, err := db.GetTestCoverageEntry(first.ID)
	if err != nil || got == nil || got.ID != first.ID || got.Surface != "GET /search" {
		t.Fatalf("get = %+v err=%v", got, err)
	}
	if missing, err := db.GetTestCoverageEntry("missing"); err != nil || missing != nil {
		t.Fatalf("missing get = %+v err=%v", missing, err)
	}

	if _, err := db.ListTestCoverageEntries("", testcoverage.Filter{}); err == nil {
		t.Fatal("blank project id accepted")
	}
	if _, err := db.UpsertTestCoverageEntry(&testcoverage.Entry{ProjectID: proj.ID, Surface: "/x", RiskArea: "injection", Outcome: "finding_recorded"}); err == nil {
		t.Fatal("invalid entry persisted")
	}
	if _, err := db.ListTestCoverageEntries(proj.ID, testcoverage.Filter{RiskArea: "made_up"}); err == nil {
		t.Fatal("invalid risk filter accepted")
	}
}
