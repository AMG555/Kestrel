package audit

import (
	"os"
	"path/filepath"
	"testing"

	"kestrel/internal/config"
	"kestrel/internal/database"
	"kestrel/internal/provenance"

	"go.uber.org/zap"
)

func TestEnableProvenanceSignsWritesAndRecordsKeyring(t *testing.T) {
	dir := t.TempDir()
	db, err := database.NewDB(filepath.Join(dir, "audit.db"), zap.NewNop())
	if err != nil {
		t.Fatalf("NewDB: %v", err)
	}
	defer db.Close()

	keyFile := filepath.Join(dir, "audit.key")
	cfg := &config.Config{}
	cfg.Audit.ProvenanceIdentity = "kestrel-agent"
	cfg.Audit.ProvenanceKeyFile = keyFile

	svc := NewService(db, cfg, zap.NewNop())
	if err := svc.EnableProvenance(); err != nil {
		t.Fatalf("EnableProvenance: %v", err)
	}
	// The key and keyring are created on first use.
	keyringPath := cfg.Audit.ProvenanceKeyringPath()
	if _, err := provenance.LoadKeyring(keyringPath); err != nil {
		t.Fatalf("keyring not created: %v", err)
	}

	svc.Record(nil, Entry{Category: "test", Action: "write", Message: "hello"})

	keyring, err := provenance.LoadKeyring(keyringPath)
	if err != nil {
		t.Fatalf("LoadKeyring: %v", err)
	}
	signed, unsigned, err := db.VerifyAuditLogProvenance(keyring)
	if err != nil {
		t.Fatalf("VerifyAuditLogProvenance: %v", err)
	}
	if signed != 1 || unsigned != 0 {
		t.Fatalf("signed=%d unsigned=%d, want 1/0", signed, unsigned)
	}
}

func TestEnableProvenanceDisabledIsNoOp(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "audit.db"), zap.NewNop())
	if err != nil {
		t.Fatalf("NewDB: %v", err)
	}
	defer db.Close()

	// Neither identity nor key file set: nothing happens, nothing is signed.
	svc := NewService(db, &config.Config{}, zap.NewNop())
	if err := svc.EnableProvenance(); err != nil {
		t.Fatalf("disabled EnableProvenance: %v", err)
	}
	svc.Record(nil, Entry{Category: "test", Action: "write", Message: "hello"})
	signed, unsigned, err := db.VerifyAuditLogProvenance(provenance.NewKeyring())
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if signed != 0 || unsigned != 1 {
		t.Fatalf("signed=%d unsigned=%d, want 0/1", signed, unsigned)
	}
}

func TestEnableProvenanceCorruptKeyFailsLoudly(t *testing.T) {
	dir := t.TempDir()
	db, err := database.NewDB(filepath.Join(dir, "audit.db"), zap.NewNop())
	if err != nil {
		t.Fatalf("NewDB: %v", err)
	}
	defer db.Close()

	keyFile := filepath.Join(dir, "audit.key")
	if err := os.WriteFile(keyFile, []byte("not base64 @@@"), 0o600); err != nil {
		t.Fatalf("seed key file: %v", err)
	}
	cfg := &config.Config{}
	cfg.Audit.ProvenanceIdentity = "kestrel-agent"
	cfg.Audit.ProvenanceKeyFile = keyFile

	svc := NewService(db, cfg, zap.NewNop())
	if err := svc.EnableProvenance(); err == nil {
		t.Fatal("a corrupt key file must fail, never silently mint a new key")
	}
}
