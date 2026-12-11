package database

import (
	"strings"
	"testing"
	"time"

	"kestrel/internal/provenance"

	"go.uber.org/zap"
)

func newAuditTestDB(t *testing.T) *DB {
	t.Helper()
	db, err := NewDB(t.TempDir()+"/audit.db", zap.NewNop())
	if err != nil {
		t.Fatalf("NewDB: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func appendAudit(t *testing.T, db *DB, id string) {
	t.Helper()
	if err := db.AppendAuditLog(&AuditLog{
		ID: id, Category: "test", Action: "write", Result: "success", Actor: "recon-agent", Message: "did a thing",
	}); err != nil {
		t.Fatalf("AppendAuditLog(%s): %v", id, err)
	}
}

func TestAuditProvenanceSignsAndVerifies(t *testing.T) {
	db := newAuditTestDB(t)

	signer, err := provenance.GenerateSigner("recon-agent")
	if err != nil {
		t.Fatalf("GenerateSigner: %v", err)
	}
	db.SetAuditProvenanceSigner(signer)

	appendAudit(t, db, "a1")
	appendAudit(t, db, "a2")

	// The stored row carries the signature and its identity.
	row, err := db.GetAuditLogByID("a1")
	if err != nil {
		t.Fatalf("GetAuditLogByID: %v", err)
	}
	if row.ProvenanceIdentity != "recon-agent" || row.ProvenanceSignature == "" {
		t.Fatalf("row was not signed: %+v", row)
	}

	keyring := provenance.NewKeyring()
	if _, err := keyring.EnsureIdentity(signer); err != nil {
		t.Fatalf("EnsureIdentity: %v", err)
	}
	signed, unsigned, err := db.VerifyAuditLogProvenance(keyring)
	if err != nil {
		t.Fatalf("VerifyAuditLogProvenance: %v", err)
	}
	if signed != 2 || unsigned != 0 {
		t.Fatalf("signed=%d unsigned=%d, want 2/0", signed, unsigned)
	}

	// The chain itself is still valid alongside the signatures.
	if ok, err := db.VerifyAuditLogChain(); err != nil || !ok {
		t.Fatalf("chain: ok=%v err=%v", ok, err)
	}

	// The list view exposes the signature too.
	list, err := db.ListAuditLogs(ListAuditLogsFilter{})
	if err != nil {
		t.Fatalf("ListAuditLogs: %v", err)
	}
	for _, r := range list {
		if r.ProvenanceSignature == "" {
			t.Fatalf("listed row %s was not signed: %+v", r.ID, r)
		}
	}
}

func TestAuditProvenanceUnsignedRowsCounted(t *testing.T) {
	db := newAuditTestDB(t)
	// No signer installed: rows are recorded unsigned and never fail verification.
	appendAudit(t, db, "u1")
	appendAudit(t, db, "u2")

	signed, unsigned, err := db.VerifyAuditLogProvenance(provenance.NewKeyring())
	if err != nil {
		t.Fatalf("VerifyAuditLogProvenance: %v", err)
	}
	if signed != 0 || unsigned != 2 {
		t.Fatalf("signed=%d unsigned=%d, want 0/2", signed, unsigned)
	}
}

func TestAuditProvenanceDetectsRewrittenHash(t *testing.T) {
	db := newAuditTestDB(t)
	signer, _ := provenance.GenerateSigner("recon-agent")
	db.SetAuditProvenanceSigner(signer)
	appendAudit(t, db, "a1")

	keyring := provenance.NewKeyring()
	_, _ = keyring.EnsureIdentity(signer)

	// A forger who can rewrite the store (and recompute the unkeyed chain) still
	// cannot forge the signature: replacing the row hash breaks it.
	if _, err := db.Exec(`DROP TRIGGER IF EXISTS trg_audit_logs_no_update`); err != nil {
		t.Fatalf("drop update trigger: %v", err)
	}
	if _, err := db.Exec(`UPDATE audit_logs SET hash = ? WHERE id = 'a1'`, strings.Repeat("ab", 32)); err != nil {
		t.Fatalf("tamper row: %v", err)
	}
	if _, _, err := db.VerifyAuditLogProvenance(keyring); err == nil {
		t.Fatal("a rewritten hash must fail provenance verification")
	}
}

func TestAuditProvenanceUnknownIdentityFails(t *testing.T) {
	db := newAuditTestDB(t)
	signer, _ := provenance.GenerateSigner("agent-x")
	db.SetAuditProvenanceSigner(signer)
	appendAudit(t, db, "a1")

	// A keyring that does not know the identity cannot verify the write.
	if _, _, err := db.VerifyAuditLogProvenance(provenance.NewKeyring()); err == nil {
		t.Fatal("an unknown signing identity must fail verification")
	}
	if _, _, err := db.VerifyAuditLogProvenance(nil); err == nil {
		t.Fatal("a nil verifier must be an error")
	}
}

func TestAuditProvenanceSurvivesArchival(t *testing.T) {
	db := newAuditTestDB(t)
	signer, _ := provenance.GenerateSigner("recon-agent")
	db.SetAuditProvenanceSigner(signer)
	appendAudit(t, db, "a1")

	keyring := provenance.NewKeyring()
	_, _ = keyring.EnsureIdentity(signer)

	// Archive the row (retention), then it must still verify from the archive.
	if _, err := db.DeleteAuditLogsBefore(time.Now().UTC().Add(time.Hour)); err != nil {
		t.Fatalf("DeleteAuditLogsBefore: %v", err)
	}
	signed, unsigned, err := db.VerifyAuditLogProvenance(keyring)
	if err != nil {
		t.Fatalf("VerifyAuditLogProvenance after archival: %v", err)
	}
	if signed != 1 || unsigned != 0 {
		t.Fatalf("archived signature lost: signed=%d unsigned=%d", signed, unsigned)
	}
}
