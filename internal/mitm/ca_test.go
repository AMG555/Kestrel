package mitm

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestCAComplementLoadPermissionsAndStatus(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "mitm-ca")
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	nowFn := func() time.Time { return now }

	ca, err := loadOrCreateCA(dir, DefaultCAValidFor, DefaultCARotateBefore, nowFn)
	if err != nil {
		t.Fatalf("loadOrCreateCA: %v", err)
	}
	if !ca.Status().Generated {
		t.Fatal("fresh CA status did not report generated")
	}
	dirInfo, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("CA dir mode = %o, want 700", dirInfo.Mode().Perm())
	}
	certPath := filepath.Join(dir, caCertFile)
	keyPath := filepath.Join(dir, caKeyFile)
	certInfo, err := os.Stat(certPath)
	if err != nil {
		t.Fatal(err)
	}
	if certInfo.Mode().Perm() != 0o644 {
		t.Fatalf("CA cert mode = %o, want 644", certInfo.Mode().Perm())
	}
	keyInfo, err := os.Stat(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if keyInfo.Mode().Perm() != 0o600 {
		t.Fatalf("CA key mode = %o, want 600", keyInfo.Mode().Perm())
	}
	certPEM := ca.CertPEM()
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		t.Fatal("CertPEM is not a certificate PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if !cert.IsCA || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		t.Fatalf("generated cert is not a CA: %+v", cert)
	}
	if cert.NotAfter.Before(now) || cert.NotBefore.After(now) {
		t.Fatalf("CA validity window does not cover now: %v..%v", cert.NotBefore, cert.NotAfter)
	}
	if len(ca.Status().CADir) == 0 || ca.Status().Fingerprint == "" {
		t.Fatalf("CA status incomplete: %+v", ca.Status())
	}
	statusJSON, err := json.Marshal(ca.Status())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(statusJSON), "PRIVATE KEY") || strings.Contains(string(statusJSON), caKeyFile) {
		t.Fatalf("CA status leaks private key information: %s", statusJSON)
	}
	if strings.Contains(string(certPEM), "PRIVATE KEY") {
		t.Fatal("CertPEM contains private key material")
	}

	// The key file has no plaintext EC private key leak into the cert.
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := pem.Decode(keyPEM)
	if kb == nil || !strings.Contains(kb.Type, "PRIVATE KEY") {
		t.Fatal("key file does not contain a private key PEM")
	}

	// Loading existing material is stable and does not regenerate.
	again, err := loadOrCreateCA(dir, DefaultCAValidFor, DefaultCARotateBefore, nowFn)
	if err != nil {
		t.Fatalf("reload CA: %v", err)
	}
	if again.Status().Generated || again.Status().Fingerprint != ca.Status().Fingerprint {
		t.Fatalf("reload changed CA: before=%+v after=%+v", ca.Status(), again.Status())
	}

	// A loose key mode is tightened on load.
	if err := os.Chmod(keyPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateCA(dir, DefaultCAValidFor, DefaultCARotateBefore, nowFn); err != nil {
		t.Fatalf("reload with loose key mode: %v", err)
	}
	keyInfo, err = os.Stat(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if keyInfo.Mode().Perm() != 0o600 {
		t.Fatalf("loose key mode was not tightened: %o", keyInfo.Mode().Perm())
	}
}

func TestCARotatesNearExpiryAndOnMismatch(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ca")
	valid := 10 * 24 * time.Hour
	rotate := 24 * time.Hour
	now := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	ca1, err := loadOrCreateCA(dir, valid, rotate, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	fp1 := ca1.Status().Fingerprint

	// Still outside the rotation window: same CA.
	caSame, err := loadOrCreateCA(dir, valid, rotate, func() time.Time { return now.Add(valid - rotate - time.Hour) })
	if err != nil {
		t.Fatal(err)
	}
	if caSame.Status().Fingerprint != fp1 {
		t.Fatal("CA rotated before entering the rotation window")
	}

	// Inside the rotation window: regenerate and report it.
	later := now.Add(valid - rotate + time.Hour)
	ca2, err := loadOrCreateCA(dir, valid, rotate, func() time.Time { return later })
	if err != nil {
		t.Fatal(err)
	}
	if !ca2.Status().Generated || !ca2.Status().Rotated {
		t.Fatalf("rotated CA status = %+v", ca2.Status())
	}
	if ca2.Status().Fingerprint == fp1 {
		t.Fatal("CA rotated but fingerprint did not change")
	}
	keyInfo, err := os.Stat(filepath.Join(dir, caKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	if keyInfo.Mode().Perm() != 0o600 {
		t.Fatalf("rotated key mode = %o, want 600", keyInfo.Mode().Perm())
	}

	// A cert/key mismatch is detected and replaced rather than trusted.
	if err := os.WriteFile(filepath.Join(dir, caCertFile), []byte("not a cert"), 0o644); err != nil {
		t.Fatal(err)
	}
	ca3, err := loadOrCreateCA(dir, valid, rotate, func() time.Time { return later })
	if err != nil {
		t.Fatal(err)
	}
	if ca3.Status().Fingerprint == ca2.Status().Fingerprint {
		t.Fatal("corrupt/mismatched CA material was reused")
	}
	if _, _, _, err := loadCAFiles(filepath.Join(dir, caCertFile), filepath.Join(dir, caKeyFile)); err != nil {
		t.Fatalf("regenerated CA files do not load: %v", err)
	}

	// Expired material rotates too.
	ca4, err := loadOrCreateCA(dir, valid, rotate, func() time.Time { return later.Add(valid + time.Hour) })
	if err != nil {
		t.Fatal(err)
	}
	if !ca4.Status().Generated || ca4.Status().Fingerprint == ca3.Status().Fingerprint {
		t.Fatal("expired CA was not rotated")
	}
}

func TestCARefusesSymlinkDirectoryAndMissingDirectory(t *testing.T) {
	if _, err := loadOrCreateCA("", time.Hour, time.Minute, nil); err == nil {
		t.Fatal("empty CA dir accepted")
	}
	realDir := t.TempDir()
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(realDir, link); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateCA(link, time.Hour, time.Minute, nil); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("symlink CA dir = %v, want symlink refusal", err)
	}
}

func TestLeafCertificateIssuanceVerificationAndCache(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ca")
	now := time.Now().UTC().Truncate(time.Second)
	ca, err := loadOrCreateCA(dir, DefaultCAValidFor, DefaultCARotateBefore, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	pool := ca.CertPool()

	leafDomain, err := ca.CertificateForHost("Example.COM")
	if err != nil {
		t.Fatalf("CertificateForHost domain: %v", err)
	}
	if len(leafDomain.Certificate) < 2 {
		t.Fatalf("leaf cert chain length = %d, want leaf + CA", len(leafDomain.Certificate))
	}
	parsed, err := x509.ParseCertificate(leafDomain.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := parsed.VerifyHostname("example.com"); err != nil {
		t.Fatalf("leaf cert does not cover example.com: %v", err)
	}
	if _, err := parsed.Verify(x509.VerifyOptions{DNSName: "example.com", Roots: pool}); err != nil {
		t.Fatalf("leaf cert does not verify under local CA: %v", err)
	}
	if _, err := parsed.Verify(x509.VerifyOptions{DNSName: "other.example", Roots: pool}); err == nil {
		t.Fatal("leaf cert verified for an unrelated host")
	}

	leafIP, err := ca.CertificateForHost("127.0.0.1")
	if err != nil {
		t.Fatalf("CertificateForHost IP: %v", err)
	}
	parsedIP, err := x509.ParseCertificate(leafIP.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parsedIP.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		t.Fatalf("leaf IP cert does not verify under local CA: %v", err)
	}
	if err := parsedIP.VerifyHostname("127.0.0.1"); err != nil {
		t.Fatalf("leaf IP cert does not cover 127.0.0.1: %v", err)
	}

	cached, err := ca.CertificateForHost("example.com")
	if err != nil {
		t.Fatal(err)
	}
	if cached != leafDomain {
		t.Fatal("leaf certificate was not cached")
	}
	if _, err := ca.CertificateForHost("https://example.com/path"); err == nil {
		t.Fatal("invalid host issued a leaf certificate")
	}

	// The cache is bounded and resets once full.
	first, err := ca.CertificateForHost("h0.example.test")
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i < maxLeafCerts; i++ {
		if _, err := ca.CertificateForHost("h" + strconv.Itoa(i) + ".example.test"); err != nil {
			t.Fatal(err)
		}
	}
	_, err = ca.CertificateForHost("h-extra.example.test")
	if err != nil {
		t.Fatal(err)
	}
	reissued, err := ca.CertificateForHost("h0.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if reissued == first {
		t.Fatal("leaf cache was not bounded/reset after reaching its cap")
	}
}
