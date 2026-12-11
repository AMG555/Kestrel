package main

import (
	"path/filepath"
	"testing"

	"kestrel/internal/config"
	"kestrel/internal/database"
	"kestrel/internal/provenance"

	"go.uber.org/zap"
)

// TestRunAuditVerifyChecksProvenance pins that `kestrel audit verify` verifies
// the per-write provenance signature (when configured) in addition to the hash
// chain: a signature that does not match the row's content hash fails the
// command while the chain itself still passes.
func TestRunAuditVerifyChecksProvenance(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "audit.db")
	keyFile := filepath.Join(dir, "audit.key")

	db, err := database.NewDB(dbPath, zap.NewNop())
	if err != nil {
		t.Fatalf("NewDB: %v", err)
	}
	signer, err := provenance.GenerateSigner("kestrel-agent")
	if err != nil {
		t.Fatalf("GenerateSigner: %v", err)
	}
	db.SetAuditProvenanceSigner(signer)
	if err := db.AppendAuditLog(&database.AuditLog{
		ID: "a1", Category: "test", Action: "write", Result: "success", Actor: "kestrel-agent", Message: "did a thing",
	}); err != nil {
		t.Fatalf("AppendAuditLog: %v", err)
	}

	cfg := &config.Config{}
	cfg.Database.Path = dbPath
	cfg.Audit.ProvenanceIdentity = "kestrel-agent"
	cfg.Audit.ProvenanceKeyFile = keyFile
	keyring := provenance.NewKeyring()
	if _, err := keyring.EnsureIdentity(signer); err != nil {
		t.Fatalf("EnsureIdentity: %v", err)
	}
	if err := keyring.Save(cfg.Audit.ProvenanceKeyringPath()); err != nil {
		t.Fatalf("Save keyring: %v", err)
	}
	db.Close()

	if err := runAuditVerify(cfg, ""); err != nil {
		t.Fatalf("a correctly signed log must verify: %v", err)
	}

	// Replace the signature with a valid-looking but wrong one. The hash chain is
	// unaffected (the signature is not part of the hash), so this isolates the
	// provenance check.
	tdb, err := database.NewDB(dbPath, zap.NewNop())
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if _, err := tdb.Exec(`DROP TRIGGER IF EXISTS trg_audit_logs_no_update`); err != nil {
		t.Fatalf("drop trigger: %v", err)
	}
	if _, err := tdb.Exec(`UPDATE audit_logs SET provenance_signature = 'AAAA' WHERE id = 'a1'`); err != nil {
		t.Fatalf("tamper signature: %v", err)
	}
	tdb.Close()

	if err := runAuditVerify(cfg, ""); err == nil {
		t.Fatal("audit verify accepted a bad provenance signature")
	}
}
