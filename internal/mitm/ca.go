package mitm

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	caCertFile   = "kestrel-mitm-ca.crt"
	caKeyFile    = "kestrel-mitm-ca.key"
	maxLeafCerts = 512
)

// CA is a local root certificate authority used to issue interception leaf
// certificates. The private key stays on disk (0600) and in memory; it is
// never exposed through a status struct, log line, HTTP response or captured
// exchange. Only the public certificate is returned by CertPEM.
type CA struct {
	dir     string
	certPEM []byte
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey

	leafKey *ecdsa.PrivateKey

	now func() time.Time

	mu        sync.Mutex
	leafs     map[string]*tls.Certificate
	generated bool
	rotated   bool
}

// CAStatus is the public, safe description of the CA. It deliberately omits
// the private key path and any private key material.
type CAStatus struct {
	CADir       string    `json:"ca_dir"`
	CertPath    string    `json:"cert_path"`
	Fingerprint string    `json:"fingerprint_sha256"`
	Subject     string    `json:"subject"`
	NotBefore   time.Time `json:"not_before"`
	NotAfter    time.Time `json:"not_after"`
	Generated   bool      `json:"generated"`
	Rotated     bool      `json:"rotated"`
}

// loadOrCreateCA loads an existing root CA from dir or generates a new one when
// missing, invalid, expired, or within the rotation window.
func loadOrCreateCA(dir string, validFor, rotateBefore time.Duration, nowFn func() time.Time) (*CA, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, fmt.Errorf("mitm CA directory is required")
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	if validFor <= 0 {
		validFor = DefaultCAValidFor
	}
	if rotateBefore <= 0 {
		rotateBefore = DefaultCARotateBefore
	}
	if err := ensurePrivateDir(dir); err != nil {
		return nil, err
	}
	certPath := filepath.Join(dir, caCertFile)
	keyPath := filepath.Join(dir, caKeyFile)

	now := nowFn()
	rotated := false
	if certPEM, key, cert, err := loadCAFiles(certPath, keyPath); err == nil {
		if now.After(cert.NotAfter) || cert.NotAfter.Sub(now) <= rotateBefore {
			rotated = true
		} else {
			if err := tightenKeyPerm(keyPath); err != nil {
				return nil, err
			}
			ca, err := newCA(dir, certPEM, cert, key, nowFn)
			if err != nil {
				return nil, err
			}
			return ca, nil
		}
	}

	certPEM, key, cert, err := generateCA(now, validFor)
	if err != nil {
		return nil, err
	}
	if err := writeFileAtomic(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: mustMarshalECKey(key)}), 0o600); err != nil {
		return nil, fmt.Errorf("write mitm CA key: %w", err)
	}
	if err := writeFileAtomic(certPath, certPEM, 0o644); err != nil {
		return nil, fmt.Errorf("write mitm CA certificate: %w", err)
	}
	ca, err := newCA(dir, certPEM, cert, key, nowFn)
	if err != nil {
		return nil, err
	}
	ca.generated = true
	ca.rotated = rotated
	return ca, nil
}

func newCA(dir string, certPEM []byte, cert *x509.Certificate, key *ecdsa.PrivateKey, nowFn func() time.Time) (*CA, error) {
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate mitm leaf key: %w", err)
	}
	return &CA{
		dir:     dir,
		certPEM: append([]byte(nil), certPEM...),
		cert:    cert,
		key:     key,
		leafKey: leafKey,
		now:     nowFn,
		leafs:   make(map[string]*tls.Certificate),
	}, nil
}

func ensurePrivateDir(dir string) error {
	info, err := os.Lstat(dir)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("mitm CA directory %q must not be a symlink", dir)
		}
		if !info.IsDir() {
			return fmt.Errorf("mitm CA path %q is not a directory", dir)
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			return fmt.Errorf("secure mitm CA directory: %w", err)
		}
		return nil
	}
	if !os.IsNotExist(err) {
		return fmt.Errorf("stat mitm CA directory: %w", err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create mitm CA directory: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return fmt.Errorf("secure mitm CA directory: %w", err)
	}
	return nil
}

func loadCAFiles(certPath, keyPath string) ([]byte, *ecdsa.PrivateKey, *x509.Certificate, error) {
	if info, err := os.Lstat(certPath); err != nil || info.Mode()&os.ModeSymlink != 0 {
		return nil, nil, nil, fmt.Errorf("CA certificate missing or symlink")
	}
	if info, err := os.Lstat(keyPath); err != nil || info.Mode()&os.ModeSymlink != 0 {
		return nil, nil, nil, fmt.Errorf("CA key missing or symlink")
	}
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, nil, nil, err
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, nil, nil, err
	}
	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil || certBlock.Type != "CERTIFICATE" {
		return nil, nil, nil, fmt.Errorf("invalid CA certificate PEM")
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, nil, nil, err
	}
	if !cert.IsCA || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, nil, nil, fmt.Errorf("stored certificate is not a CA certificate")
	}
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return nil, nil, nil, fmt.Errorf("invalid CA key PEM")
	}
	var key *ecdsa.PrivateKey
	switch keyBlock.Type {
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(keyBlock.Bytes)
	case "PRIVATE KEY":
		var parsed any
		parsed, err = x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
		if err == nil {
			var ok bool
			key, ok = parsed.(*ecdsa.PrivateKey)
			if !ok {
				err = fmt.Errorf("unsupported CA key type")
			}
		}
	default:
		err = fmt.Errorf("unsupported CA key PEM type %q", keyBlock.Type)
	}
	if err != nil {
		return nil, nil, nil, err
	}
	if cert.PublicKeyAlgorithm != x509.ECDSA {
		return nil, nil, nil, fmt.Errorf("CA certificate is not ECDSA")
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(&key.PublicKey) {
		return nil, nil, nil, fmt.Errorf("CA certificate and key do not match")
	}
	return certPEM, key, cert, nil
}

func tightenKeyPerm(keyPath string) error {
	info, err := os.Lstat(keyPath)
	if err != nil {
		return fmt.Errorf("stat mitm CA key: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("mitm CA key path must not be a symlink")
	}
	if info.Mode().Perm() != 0o600 {
		if err := os.Chmod(keyPath, 0o600); err != nil {
			return fmt.Errorf("secure mitm CA key permissions: %w", err)
		}
	}
	return nil
}

func generateCA(now time.Time, validFor time.Duration) ([]byte, *ecdsa.PrivateKey, *x509.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("generate mitm CA key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{"Kestrel Local Proxy"},
			CommonName:   "Kestrel Local MITM CA",
		},
		NotBefore:             now.Add(-5 * time.Minute).UTC(),
		NotAfter:              now.Add(validFor).UTC(),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("create mitm CA certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return certPEM, key, cert, nil
}

func mustMarshalECKey(key *ecdsa.PrivateKey) []byte {
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		// P-256 keys always marshal; panic would be worse than returning nil,
		// which makes the caller fail on PEM encoding.
		return nil
	}
	return der
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	for {
		n, err := rand.Int(rand.Reader, limit)
		if err != nil {
			return nil, fmt.Errorf("generate certificate serial: %w", err)
		}
		if n.Sign() > 0 {
			return n, nil
		}
	}
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".kestrel-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// CertPEM returns a copy of the public root CA certificate PEM. The private
// key is never returned.
func (c *CA) CertPEM() []byte {
	if c == nil {
		return nil
	}
	return append([]byte(nil), c.certPEM...)
}

// Status returns the safe public description of the CA.
func (c *CA) Status() CAStatus {
	if c == nil || c.cert == nil {
		return CAStatus{}
	}
	sum := sha256.Sum256(c.cert.Raw)
	return CAStatus{
		CADir:       c.dir,
		CertPath:    filepath.Join(c.dir, caCertFile),
		Fingerprint: hex.EncodeToString(sum[:]),
		Subject:     c.cert.Subject.String(),
		NotBefore:   c.cert.NotBefore.UTC(),
		NotAfter:    c.cert.NotAfter.UTC(),
		Generated:   c.generated,
		Rotated:     c.rotated,
	}
}

// CertificateForHost returns a cached or freshly issued leaf certificate for
// host, signed by this CA. The leaf key is kept in memory only.
func (c *CA) CertificateForHost(host string) (*tls.Certificate, error) {
	if c == nil || c.cert == nil || c.key == nil {
		return nil, fmt.Errorf("mitm CA is not initialized")
	}
	canonical, err := CanonicalHost(host)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if cert, ok := c.leafs[canonical]; ok {
		return cert, nil
	}
	if len(c.leafs) >= maxLeafCerts {
		c.leafs = make(map[string]*tls.Certificate)
	}
	now := c.now()
	notBefore := now.Add(-1 * time.Hour).UTC()
	notAfter := now.Add(LeafCertLifetime).UTC()
	if notAfter.After(c.cert.NotAfter) {
		notAfter = c.cert.NotAfter
	}
	if !notAfter.After(now) {
		return nil, fmt.Errorf("mitm CA certificate has expired")
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{Organization: []string{"Kestrel Local Proxy"}, CommonName: canonical},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if ip := net.ParseIP(canonical); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{canonical}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, &c.leafKey.PublicKey, c.key)
	if err != nil {
		return nil, fmt.Errorf("issue leaf certificate for %s: %w", canonical, err)
	}
	cert := &tls.Certificate{
		Certificate: [][]byte{der, c.cert.Raw},
		PrivateKey:  c.leafKey,
	}
	c.leafs[canonical] = cert
	return cert, nil
}

// CertPool returns a pool containing the public root certificate, useful for
// local tests that verify certificates issued by this CA.
func (c *CA) CertPool() *x509.CertPool {
	pool := x509.NewCertPool()
	if c != nil {
		pool.AppendCertsFromPEM(c.certPEM)
	}
	return pool
}
