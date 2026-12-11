// Package provenance binds a platform write to a signing identity with an
// Ed25519 signature, complementing the hash-chained audit log.
//
// The audit chain proves integrity and ordering with an unkeyed digest: anyone
// who can rewrite the store can recompute the whole chain so every hash still
// verifies. A per-write signature whose private key never lives in the store
// closes that gap — a record forged by rewriting the database cannot produce a
// valid signature over the write's content address without the key. The
// signature is bound to an identity (the agent that authored the write), and the
// public keys of those identities are recorded in a keyring so a verifier can
// check a signature later without the private key.
//
// The signed bytes are a canonical, newline-delimited message that binds a
// domain subject, the identity and the content address, so a signature over one
// class of write can never be replayed as another and cannot be re-attributed to
// a different identity.
package provenance

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"

	"kestrel/internal/atomicfile"
)

// Algo is the only signature algorithm this build issues.
const Algo = "ed25519"

// SubjectAuditWrite is the domain subject bound into every audit-write
// signature.
const SubjectAuditWrite = "audit-write"

// KeyringVersion is the keyring file schema version.
const KeyringVersion = 1

// canonical returns the exact bytes that are signed and verified. Every field is
// newline-delimited and none may contain a newline (validated on both sides), so
// the encoding is unambiguous.
func canonical(subject, identity, contentHash string) []byte {
	return []byte("kestrel-provenance/v1\n" + subject + "\n" + identity + "\n" + contentHash)
}

// Signature is one signed subject, bound to the identity that produced it.
type Signature struct {
	Identity string `json:"identity"`
	Algo     string `json:"algo"`
	Value    string `json:"value"`
}

// Signer holds an identity's private key and signs content addresses on its
// behalf.
type Signer struct {
	identity string
	priv     ed25519.PrivateKey
}

// GenerateSigner creates a new random key for identity.
func GenerateSigner(identity string) (*Signer, error) {
	if err := validateIdentity(identity); err != nil {
		return nil, err
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("provenance: generate key: %w", err)
	}
	return &Signer{identity: identity, priv: priv}, nil
}

// NewSignerFromSeed rebuilds a signer from a 32-byte seed.
func NewSignerFromSeed(identity string, seed []byte) (*Signer, error) {
	if err := validateIdentity(identity); err != nil {
		return nil, err
	}
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("provenance: seed must be %d bytes, got %d", ed25519.SeedSize, len(seed))
	}
	return &Signer{identity: identity, priv: ed25519.NewKeyFromSeed(seed)}, nil
}

// Identity is the signing identity (the agent the signature is bound to).
func (s *Signer) Identity() string { return s.identity }

// Seed is the private seed, for persistence by the caller.
func (s *Signer) Seed() []byte {
	if s == nil {
		return nil
	}
	return s.priv.Seed()
}

// PublicKey is the verifier's half of the key.
func (s *Signer) PublicKey() ed25519.PublicKey {
	if s == nil {
		return nil
	}
	return s.priv.Public().(ed25519.PublicKey)
}

// Sign signs subject over contentHash as this identity.
func (s *Signer) Sign(subject, contentHash string) (Signature, error) {
	if s == nil {
		return Signature{}, errors.New("provenance: nil signer")
	}
	if err := validateSubject(subject); err != nil {
		return Signature{}, err
	}
	if err := validateIdentity(s.identity); err != nil {
		return Signature{}, err
	}
	if err := validateContentHash(contentHash); err != nil {
		return Signature{}, err
	}
	raw := ed25519.Sign(s.priv, canonical(subject, s.identity, contentHash))
	return Signature{Identity: s.identity, Algo: Algo, Value: base64.StdEncoding.EncodeToString(raw)}, nil
}

// SignAuditWrite signs an audit row's content address as this identity and
// returns (identity, base64 signature). It never fails the caller: an
// un-signable write returns empty values so the row is recorded unsigned, since
// dropping an audit record over a signing problem would be worse than recording
// it unsigned. It satisfies the audit store's signer seam.
func (s *Signer) SignAuditWrite(contentHash string) (identity, signature string) {
	sig, err := s.Sign(SubjectAuditWrite, contentHash)
	if err != nil {
		return "", ""
	}
	return sig.Identity, sig.Value
}

// Verify checks that sigB64 is a valid signature by pub over the canonical
// message for (subject, identity, contentHash).
func Verify(pub ed25519.PublicKey, subject, identity, contentHash, sigB64 string) error {
	if err := validateSubject(subject); err != nil {
		return err
	}
	if err := validateIdentity(identity); err != nil {
		return err
	}
	if err := validateContentHash(contentHash); err != nil {
		return err
	}
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("provenance: public key must be %d bytes, got %d", ed25519.PublicKeySize, len(pub))
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sigB64))
	if err != nil {
		return fmt.Errorf("provenance: signature is not valid base64: %w", err)
	}
	if !ed25519.Verify(pub, canonical(subject, identity, contentHash), raw) {
		return errors.New("provenance: signature does not verify")
	}
	return nil
}

// Keyring maps signing identities to their public keys and verifies signatures
// without any private key. It is the verifier's side of the scheme and is safe
// for concurrent use.
type Keyring struct {
	mu   sync.RWMutex
	keys map[string]ed25519.PublicKey
}

// NewKeyring returns an empty keyring.
func NewKeyring() *Keyring {
	return &Keyring{keys: make(map[string]ed25519.PublicKey)}
}

// Add records identity's public key. Re-adding the same key is a no-op;
// re-adding a different key for the same identity is refused (a key rotation
// must be an explicit, audited operation, not a silent overwrite).
func (k *Keyring) Add(identity string, pub ed25519.PublicKey) error {
	if k == nil {
		return errors.New("provenance: nil keyring")
	}
	if err := validateIdentity(identity); err != nil {
		return err
	}
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("provenance: public key must be %d bytes, got %d", ed25519.PublicKeySize, len(pub))
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.keys == nil {
		k.keys = make(map[string]ed25519.PublicKey)
	}
	if existing, ok := k.keys[identity]; ok && !existing.Equal(pub) {
		return fmt.Errorf("provenance: identity %q already has a different key", identity)
	}
	k.keys[identity] = pub
	return nil
}

// PublicKey returns the recorded key for identity.
func (k *Keyring) PublicKey(identity string) (ed25519.PublicKey, bool) {
	if k == nil {
		return nil, false
	}
	k.mu.RLock()
	defer k.mu.RUnlock()
	pub, ok := k.keys[identity]
	return pub, ok
}

// Identities returns the recorded identities, sorted.
func (k *Keyring) Identities() []string {
	if k == nil {
		return nil
	}
	k.mu.RLock()
	defer k.mu.RUnlock()
	out := make([]string, 0, len(k.keys))
	for id := range k.keys {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// Len returns the number of recorded identities.
func (k *Keyring) Len() int {
	if k == nil {
		return 0
	}
	k.mu.RLock()
	defer k.mu.RUnlock()
	return len(k.keys)
}

// Verify checks a signature against the key recorded for identity.
func (k *Keyring) Verify(subject, identity, contentHash, sigB64 string) error {
	pub, ok := k.PublicKey(identity)
	if !ok {
		return fmt.Errorf("provenance: identity %q is not in the keyring", identity)
	}
	return Verify(pub, subject, identity, contentHash, sigB64)
}

// VerifyAuditWrite verifies an audit-write signature. It satisfies the audit
// store's verifier seam.
func (k *Keyring) VerifyAuditWrite(identity, contentHash, signature string) error {
	return k.Verify(SubjectAuditWrite, identity, contentHash, signature)
}

type keyringFile struct {
	Version int        `json:"version"`
	Keys    []keyEntry `json:"keys"`
}

type keyEntry struct {
	Identity  string `json:"identity"`
	Algo      string `json:"algo"`
	PublicKey string `json:"public_key"`
}

// Save writes the keyring to path atomically.
func (k *Keyring) Save(path string) error {
	if k == nil {
		return errors.New("provenance: nil keyring")
	}
	if strings.TrimSpace(path) == "" {
		return errors.New("provenance: empty keyring path")
	}
	k.mu.RLock()
	ids := make([]string, 0, len(k.keys))
	for id := range k.keys {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	file := keyringFile{Version: KeyringVersion}
	for _, id := range ids {
		if file.Keys == nil {
			file.Keys = []keyEntry{}
		}
		file.Keys = append(file.Keys, keyEntry{
			Identity:  id,
			Algo:      Algo,
			PublicKey: base64.StdEncoding.EncodeToString(k.keys[id]),
		})
	}
	k.mu.RUnlock()
	if file.Keys == nil {
		file.Keys = []keyEntry{}
	}
	data, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		return fmt.Errorf("provenance: encode keyring: %w", err)
	}
	return atomicfile.WriteFile(path, append(data, '\n'), 0o644)
}

// LoadKeyring reads a keyring from path. A missing file yields an empty keyring
// (not an error) so a first run can create one.
func LoadKeyring(path string) (*Keyring, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return NewKeyring(), nil
		}
		return nil, err
	}
	var file keyringFile
	if err := json.Unmarshal(data, &file); err != nil {
		return nil, fmt.Errorf("provenance: parse keyring %s: %w", path, err)
	}
	if file.Version != KeyringVersion {
		return nil, fmt.Errorf("provenance: unsupported keyring version %d (want %d)", file.Version, KeyringVersion)
	}
	k := NewKeyring()
	for _, e := range file.Keys {
		if e.Algo != Algo {
			return nil, fmt.Errorf("provenance: keyring entry %q has unsupported algorithm %q", e.Identity, e.Algo)
		}
		raw, err := base64.StdEncoding.DecodeString(e.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("provenance: keyring entry %q has an invalid public key: %w", e.Identity, err)
		}
		if err := k.Add(e.Identity, ed25519.PublicKey(raw)); err != nil {
			return nil, err
		}
	}
	return k, nil
}

// EnsureIdentity records signer's public key in the keyring under its identity
// and reports whether the keyring changed.
func (k *Keyring) EnsureIdentity(s *Signer) (bool, error) {
	if k == nil || s == nil {
		return false, errors.New("provenance: nil keyring or signer")
	}
	if existing, ok := k.PublicKey(s.Identity()); ok && existing.Equal(s.PublicKey()) {
		return false, nil
	}
	if err := k.Add(s.Identity(), s.PublicKey()); err != nil {
		return false, err
	}
	return true, nil
}

// LoadOrCreateSigner loads identity's seed from path, or generates and persists
// one when the file is absent. The bool reports whether a new key was created.
func LoadOrCreateSigner(identity, path string) (signer *Signer, created bool, err error) {
	if err := validateIdentity(identity); err != nil {
		return nil, false, err
	}
	if strings.TrimSpace(path) == "" {
		return nil, false, errors.New("provenance: empty signing key path")
	}
	data, err := os.ReadFile(path)
	if err == nil {
		seed, derr := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
		if derr != nil {
			return nil, false, fmt.Errorf("provenance: signing key %s is not valid base64: %w", path, derr)
		}
		s, nerr := NewSignerFromSeed(identity, seed)
		if nerr != nil {
			return nil, false, nerr
		}
		return s, false, nil
	}
	if !os.IsNotExist(err) {
		return nil, false, err
	}
	s, gerr := GenerateSigner(identity)
	if gerr != nil {
		return nil, false, gerr
	}
	if werr := atomicfile.WriteFile(path, []byte(base64.StdEncoding.EncodeToString(s.Seed())+"\n"), 0o600); werr != nil {
		return nil, false, fmt.Errorf("provenance: persist signing key: %w", werr)
	}
	return s, true, nil
}

func validateIdentity(identity string) error {
	if err := validateField("identity", identity); err != nil {
		return err
	}
	return nil
}

func validateSubject(subject string) error {
	return validateField("subject", subject)
}

func validateContentHash(contentHash string) error {
	if len(contentHash) != 64 {
		return fmt.Errorf("provenance: content hash must be a 64-char hex sha256, got %q", contentHash)
	}
	if _, err := hex.DecodeString(contentHash); err != nil {
		return fmt.Errorf("provenance: content hash is not valid hex: %w", err)
	}
	return nil
}

func validateField(name, v string) error {
	if strings.TrimSpace(v) == "" {
		return fmt.Errorf("provenance: empty %s", name)
	}
	if strings.ContainsAny(v, "\n\r") {
		return fmt.Errorf("provenance: %s must not contain a newline", name)
	}
	if len(v) > 1024 {
		return fmt.Errorf("provenance: %s too long (%d bytes)", name, len(v))
	}
	return nil
}
