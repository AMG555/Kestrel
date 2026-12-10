// Package authorization records who authorized an engagement, under what terms,
// over which exact scope document, and until when — and lets a run prove that
// the recorded permission still matches the work it is about to do.
//
// It is the legal counterpart to the network-layer scope guard: the scope file
// says *where* traffic may go, an authorization receipt says *who* said that was
// allowed, over *which byte-exact scope document*, and *for how long*. Receipts
// are append-only and content-addressed, so a record cannot be edited in place
// without changing its id, and a revocation is another appended record rather
// than a deletion. A mismatch (expired, revoked, different scope text) is
// reported as a distinct status, never silently treated as authorized.
package authorization

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"
)

// SchemaVersion is bumped when the receipt shape changes incompatibly.
const SchemaVersion = 1

// DefaultAttestation is the statement recorded with every receipt. It is part of
// the receipt's content address, so it cannot be swapped after the fact.
const DefaultAttestation = "I confirm that I am authorized to commission security testing of the listed targets, that the testing will stay within the referenced scope, and that this authorization may be verified by the operator."

// Receipt is a content-addressed record of authorization to test.
type Receipt struct {
	Version      int       `json:"version"`
	ID           string    `json:"id"`
	CreatedAt    time.Time `json:"created_at"`
	AuthorizedBy string    `json:"authorized_by"`
	Organization string    `json:"organization,omitempty"`
	Engagement   string    `json:"engagement,omitempty"`
	// Targets are the hosts/CIDRs the authorization covers. A bare host covers
	// exactly that host; `*.example.com` covers the apex and its subdomains; a
	// CIDR covers the addresses it contains.
	Targets []string `json:"targets"`
	// ScopeFile is the human-readable reference to the scope document the
	// authorization was written against, and ScopeDigest is its SHA-256.
	ScopeFile   string `json:"scope_file,omitempty"`
	ScopeDigest string `json:"scope_digest,omitempty"`
	// TermsFile / TermsDigest reference the contract or rules of engagement.
	// The text itself is deliberately not copied into the log.
	TermsFile   string    `json:"terms_file,omitempty"`
	TermsDigest string    `json:"terms_digest,omitempty"`
	Attestation string    `json:"attestation"`
	ValidFrom   time.Time `json:"valid_from"`
	ExpiresAt   time.Time `json:"expires_at,omitempty"`
	Note        string    `json:"note,omitempty"`
	RecordedBy  string    `json:"recorded_by,omitempty"`
}

// NewOptions describes a receipt to record.
type NewOptions struct {
	AuthorizedBy string
	Organization string
	Engagement   string
	Targets      []string
	// ScopeFile is read and hashed; ScopeDigest overrides the hash when the
	// scope bytes are already known to the caller.
	ScopeFile   string
	ScopeDigest string
	// TermsFile is read and hashed; TermsDigest overrides it. Terms are
	// referenced by digest, never copied.
	TermsFile   string
	TermsDigest string
	Attestation string
	ValidFrom   time.Time
	ExpiresAt   time.Time
	Note        string
	RecordedBy  string
	Now         time.Time
}

// New builds a receipt, validating that it is meaningful and computing its
// content address.
func New(opts NewOptions) (*Receipt, error) {
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	now = now.UTC().Truncate(time.Second)

	authorizedBy := strings.TrimSpace(opts.AuthorizedBy)
	if authorizedBy == "" {
		return nil, fmt.Errorf("authorization requires -authorized-by (the person or role who granted permission)")
	}

	targets, err := NormalizeTargets(opts.Targets)
	if err != nil {
		return nil, err
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("authorization requires at least one -target")
	}

	scopeFile := strings.TrimSpace(opts.ScopeFile)
	scopeDigest := strings.TrimSpace(opts.ScopeDigest)
	if scopeDigest == "" && scopeFile != "" {
		scopeDigest, err = DigestFile(scopeFile)
		if err != nil {
			return nil, fmt.Errorf("cannot digest scope file: %w", err)
		}
	}
	if scopeDigest != "" {
		d, derr := normalizeDigest(scopeDigest)
		if derr != nil {
			return nil, fmt.Errorf("invalid scope digest: %w", derr)
		}
		scopeDigest = d
	}

	termsFile := strings.TrimSpace(opts.TermsFile)
	termsDigest := strings.TrimSpace(opts.TermsDigest)
	if termsDigest == "" && termsFile != "" {
		termsDigest, err = DigestFile(termsFile)
		if err != nil {
			return nil, fmt.Errorf("cannot digest terms file: %w", err)
		}
	}
	if termsDigest != "" {
		d, derr := normalizeDigest(termsDigest)
		if derr != nil {
			return nil, fmt.Errorf("invalid terms digest: %w", derr)
		}
		termsDigest = d
	}

	validFrom := opts.ValidFrom
	if validFrom.IsZero() {
		validFrom = now
	}
	validFrom = validFrom.UTC().Truncate(time.Second)
	expiresAt := opts.ExpiresAt
	if !expiresAt.IsZero() {
		expiresAt = expiresAt.UTC().Truncate(time.Second)
		if !expiresAt.After(validFrom) {
			return nil, fmt.Errorf("expiry %s must be after the validity start %s",
				expiresAt.Format(time.RFC3339), validFrom.Format(time.RFC3339))
		}
	}

	attestation := strings.TrimSpace(opts.Attestation)
	if attestation == "" {
		attestation = DefaultAttestation
	}

	r := &Receipt{
		Version:      SchemaVersion,
		CreatedAt:    now,
		AuthorizedBy: authorizedBy,
		Organization: strings.TrimSpace(opts.Organization),
		Engagement:   strings.TrimSpace(opts.Engagement),
		Targets:      targets,
		ScopeFile:    scopeFile,
		ScopeDigest:  scopeDigest,
		TermsFile:    termsFile,
		TermsDigest:  termsDigest,
		Attestation:  attestation,
		ValidFrom:    validFrom,
		ExpiresAt:    expiresAt,
		Note:         strings.TrimSpace(opts.Note),
		RecordedBy:   strings.TrimSpace(opts.RecordedBy),
	}
	r.ID = r.computeID()
	return r, nil
}

// Validate checks that a decoded receipt is self-consistent. A receipt whose id
// does not match its content has been edited after the fact and is rejected.
func (r *Receipt) Validate() error {
	if r == nil {
		return fmt.Errorf("authorization receipt is nil")
	}
	if strings.TrimSpace(r.AuthorizedBy) == "" {
		return fmt.Errorf("authorization receipt %q has no authorized_by", r.ID)
	}
	targets, err := NormalizeTargets(r.Targets)
	if err != nil {
		return err
	}
	if len(targets) == 0 {
		return fmt.Errorf("authorization receipt %q lists no targets", r.ID)
	}
	if r.Version == 0 {
		r.Version = SchemaVersion
	}
	if r.Version > SchemaVersion {
		return fmt.Errorf("authorization receipt %q uses unsupported schema version %d", r.ID, r.Version)
	}
	if strings.TrimSpace(r.ID) == "" {
		r.ID = r.computeID()
		return nil
	}
	if want := r.computeID(); want != r.ID {
		return fmt.Errorf("authorization receipt %q content does not match its id (computed %s): the record was modified", r.ID, want)
	}
	return nil
}

// computeID is the SHA-256 of the canonical receipt body (everything except the
// id itself), so the id changes if any recorded fact changes.
func (r *Receipt) computeID() string {
	clone := *r
	clone.ID = ""
	b, err := json.Marshal(clone)
	if err != nil {
		return ""
	}
	return "auth-" + DigestBytes(b)[:32]
}

// Expired reports whether the receipt is past its expiry at now.
func (r *Receipt) Expired(now time.Time) bool {
	return r != nil && !r.ExpiresAt.IsZero() && now.After(r.ExpiresAt)
}

// Active reports whether the receipt is valid at now and not revoked. Revocation
// is a property of the log, not of the receipt, so callers that hold only a
// receipt get the time-based answer.
func (r *Receipt) Active(now time.Time) bool {
	if r == nil {
		return false
	}
	if !r.ValidFrom.IsZero() && now.Before(r.ValidFrom) {
		return false
	}
	return !r.Expired(now)
}

// NormalizeTargets trims, de-duplicates and sorts the target list so that the
// same set of targets always produces the same content address.
func NormalizeTargets(targets []string) ([]string, error) {
	seen := make(map[string]struct{}, len(targets))
	out := make([]string, 0, len(targets))
	for _, t := range targets {
		s := strings.TrimSpace(t)
		if s == "" {
			continue
		}
		key := strings.ToLower(s)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i]) < strings.ToLower(out[j]) })
	return out, nil
}

// DigestBytes returns the lowercase hex SHA-256 of b.
func DigestBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// DigestFile returns the lowercase hex SHA-256 of the file at path.
func DigestFile(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return DigestBytes(b), nil
}

// normalizeDigest accepts "sha256:<hex>" or bare hex and returns bare lowercase hex.
func normalizeDigest(s string) (string, error) {
	d := strings.ToLower(strings.TrimSpace(s))
	d = strings.TrimPrefix(d, "sha256:")
	if d == "" {
		return "", fmt.Errorf("empty digest")
	}
	for _, c := range d {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return "", fmt.Errorf("not a hex digest: %q", s)
		}
	}
	return d, nil
}
