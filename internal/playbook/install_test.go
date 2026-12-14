package playbook

import (
	"context"
	"path/filepath"
	"testing"

	"kestrel/internal/database"

	"go.uber.org/zap"
)

// TestInstallSeedsAndIsIdempotent pins the two guarantees an install must keep:
// a fresh preset is created enabled, and a byte-identical re-install is a no-op
// rather than a version bump.
func TestInstallSeedsAndIsIdempotent(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "playbook-install.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	p, res, err := Install(context.Background(), db, "quick-recon")
	if err != nil {
		t.Fatalf("Install: %v", err)
	}
	if !res.Created || !res.Changed {
		t.Fatalf("first install = %+v, want created+changed", res)
	}
	if res.Version != 1 {
		t.Fatalf("first install version = %d, want 1", res.Version)
	}
	if res.ID != ID(p.Name) {
		t.Fatalf("install id = %q, want %q", res.ID, ID(p.Name))
	}

	wf, err := db.GetWorkflowDefinition(res.ID)
	if err != nil || wf == nil {
		t.Fatalf("GetWorkflowDefinition: %+v err=%v", wf, err)
	}
	if !wf.Enabled || wf.Name != p.Title || wf.GraphJSON != p.Graph {
		t.Fatalf("seeded workflow = %+v", wf)
	}

	_, res2, err := Install(context.Background(), db, "playbook-quick-recon")
	if err != nil {
		t.Fatalf("re-install: %v", err)
	}
	if res2.Changed || res2.Created {
		t.Fatalf("re-install = %+v, want a no-op", res2)
	}
	if res2.Version != 1 {
		t.Fatalf("idempotent re-install bumped version to %d", res2.Version)
	}
	after, err := db.GetWorkflowDefinition(res.ID)
	if err != nil || after == nil {
		t.Fatalf("GetWorkflowDefinition after re-install: %+v err=%v", after, err)
	}
	if after.Version != 1 {
		t.Fatalf("stored version after re-install = %d, want 1", after.Version)
	}
}

// TestInstallReplacesDivergentDefinition proves an install heals a store entry
// that drifted from the shipped preset, advancing the version exactly once.
func TestInstallReplacesDivergentDefinition(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "playbook-drift.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	p, res, err := Install(context.Background(), db, "findings-digest")
	if err != nil {
		t.Fatal(err)
	}
	// Simulate an operator editing the stored definition.
	stored, err := db.GetWorkflowDefinition(res.ID)
	if err != nil || stored == nil {
		t.Fatalf("GetWorkflowDefinition: %+v err=%v", stored, err)
	}
	stored.GraphJSON = `{"nodes":[],"edges":[],"config":{}}`
	if err := db.UpsertWorkflowDefinition(stored); err != nil {
		t.Fatal(err)
	}
	tampered, err := db.GetWorkflowDefinition(res.ID)
	if err != nil || tampered == nil {
		t.Fatalf("GetWorkflowDefinition after tamper: %+v err=%v", tampered, err)
	}

	_, res2, err := Install(context.Background(), db, p.Name)
	if err != nil {
		t.Fatalf("healing install: %v", err)
	}
	if !res2.Changed || res2.Created {
		t.Fatalf("healing install = %+v, want changed (not created)", res2)
	}
	if res2.Version != tampered.Version+1 {
		t.Fatalf("healing install version = %d, want %d", res2.Version, tampered.Version+1)
	}
	healed, err := db.GetWorkflowDefinition(res.ID)
	if err != nil || healed == nil {
		t.Fatalf("GetWorkflowDefinition after heal: %+v err=%v", healed, err)
	}
	if healed.GraphJSON != p.Graph {
		t.Fatal("healing install did not restore the shipped graph")
	}
}

func TestInstallRejectsUnknownNameAndNoDatabase(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "playbook-errors.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	if _, _, err := Install(context.Background(), db, "does-not-exist"); err == nil {
		t.Fatal("an unknown preset was installed")
	}
	if _, _, err := Install(context.Background(), nil, "quick-recon"); err == nil {
		t.Fatal("a nil database was accepted")
	}
}
