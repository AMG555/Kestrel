// Package reportcheckpoint records a verifiable lineage for published reports.
//
// A publication manifest (internal/publication) is a content address for one
// bundle: it proves the bytes on disk are the bytes that were published, but it
// says nothing about where that bundle sits in a sequence of deliveries. When a
// report is re-generated for a later run — a retest, a resumed engagement, a
// re-cut deliverable — a reader needs to know which report came first and that
// no intermediate report was silently dropped. A checkpoint pins one
// publication by its manifest digest, records the digest of the checkpoint it
// descends from (its ancestor), and is itself content-addressed, so a chain of
// checkpoints proves an ordered, gap-free lineage of reports.
//
// A checkpoint is deliberately timestamp-free: its bytes are a pure function of
// (sequence, publication version, manifest digest, ancestor digest), so
// re-driving the same publication yields the same checkpoint and a chain is
// reproducible rather than clock-dependent. Nothing here reads the network or a
// datastore; it is a pure function of its inputs plus the publication manifest
// the caller resolves.
package reportcheckpoint

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"kestrel/internal/atomicfile"
)

// Filename is the fixed name a bundle's checkpoint is written under.
const Filename = "REPORT-CHECKPOINT.json"

// Version is the checkpoint schema version; it is bumped when the shape changes
// incompatibly.
const Version = 1

// Checkpoint is one link in a report lineage.
type Checkpoint struct {
	// Version is the checkpoint schema version (always Version for this build).
	Version int `json:"version"`
	// Sequence is the 1-based position in the chain; the genesis checkpoint is 1.
	Sequence int64 `json:"sequence"`
	// PublicationVersion is the manifest schema version of the publication the
	// checkpoint pins (publication.Manifest.Version).
	PublicationVersion int `json:"publication_version"`
	// ManifestDigest is the content address of the publication this checkpoint
	// pins. A reader re-derives it from the bundle's entries and refuses a
	// mismatch.
	ManifestDigest string `json:"manifest_digest"`
	// AncestorDigest is the Digest of the previous checkpoint in the chain. It
	// is empty only for the genesis checkpoint.
	AncestorDigest string `json:"ancestor_digest,omitempty"`
	// Digest is this checkpoint's own content address over the fields above.
	Digest string `json:"digest"`
}

// Path returns the checkpoint path inside a bundle directory.
func Path(dir string) string {
	return filepath.Join(dir, Filename)
}

// Next builds the checkpoint that follows prev and pins (publicationVersion,
// manifestDigest). A nil prev starts a new chain at sequence 1; otherwise the
// new checkpoint's ancestor is prev's content address. It fails if prev is
// itself invalid, so a corrupt link cannot be extended.
func Next(prev *Checkpoint, publicationVersion int, manifestDigest string) (Checkpoint, error) {
	manifestDigest = strings.ToLower(strings.TrimSpace(manifestDigest))
	if err := validateDigest("manifest_digest", manifestDigest); err != nil {
		return Checkpoint{}, err
	}
	cp := Checkpoint{
		Version:            Version,
		Sequence:           1,
		PublicationVersion: publicationVersion,
		ManifestDigest:     manifestDigest,
	}
	if prev != nil {
		if err := prev.Validate(); err != nil {
			return Checkpoint{}, fmt.Errorf("cannot extend an invalid checkpoint: %w", err)
		}
		cp.Sequence = prev.Sequence + 1
		cp.AncestorDigest = prev.Digest
	}
	cp.Digest = cp.contentAddress()
	return cp, nil
}

// contentAddress is the checkpoint's own digest: a SHA-256 over a canonical,
// newline-separated encoding of its identity fields. The trailing newline and
// explicit field order keep the encoding unambiguous.
func (c Checkpoint) contentAddress() string {
	h := sha256.New()
	fmt.Fprintf(h, "kestrel-report-checkpoint/%d\n", Version)
	fmt.Fprintf(h, "sequence=%d\n", c.Sequence)
	fmt.Fprintf(h, "publication_version=%d\n", c.PublicationVersion)
	fmt.Fprintf(h, "manifest_digest=%s\n", c.ManifestDigest)
	fmt.Fprintf(h, "ancestor_digest=%s\n", c.AncestorDigest)
	return hex.EncodeToString(h.Sum(nil))
}

// Validate reports whether a single checkpoint is internally consistent: a
// supported schema version, a positive sequence, well-formed content addresses,
// a genesis link with no ancestor, and a self-digest that matches its fields.
func (c Checkpoint) Validate() error {
	if c.Version != Version {
		return fmt.Errorf("unsupported checkpoint version %d (want %d)", c.Version, Version)
	}
	if c.Sequence < 1 {
		return fmt.Errorf("checkpoint sequence must be >= 1, got %d", c.Sequence)
	}
	if err := validateDigest("manifest_digest", c.ManifestDigest); err != nil {
		return err
	}
	if c.Sequence == 1 {
		if c.AncestorDigest != "" {
			return fmt.Errorf("the genesis checkpoint (sequence 1) must not name an ancestor")
		}
	} else if err := validateDigest("ancestor_digest", c.AncestorDigest); err != nil {
		return err
	}
	if err := validateDigest("digest", c.Digest); err != nil {
		return err
	}
	if got := c.contentAddress(); got != c.Digest {
		return fmt.Errorf("checkpoint digest mismatch (want %s, got %s)", c.Digest, got)
	}
	return nil
}

// VerifyChain proves that an ordered sequence of checkpoints is a coherent
// lineage: every link is internally valid, the sequence increases by exactly one
// from a genesis checkpoint, and each checkpoint's ancestor is the content
// address of the one before it. A missing or reordered link fails.
func VerifyChain(chain []Checkpoint) error {
	if len(chain) == 0 {
		return fmt.Errorf("empty checkpoint chain")
	}
	for i, cp := range chain {
		if err := cp.Validate(); err != nil {
			return fmt.Errorf("checkpoint %d: %w", i, err)
		}
		if i == 0 {
			if cp.Sequence != 1 {
				return fmt.Errorf("chain must start at a genesis checkpoint (sequence 1), got %d", cp.Sequence)
			}
			continue
		}
		prev := chain[i-1]
		if cp.Sequence != prev.Sequence+1 {
			return fmt.Errorf("checkpoint %d: sequence jumped from %d to %d", i, prev.Sequence, cp.Sequence)
		}
		if cp.AncestorDigest != prev.Digest {
			return fmt.Errorf("checkpoint %d: ancestor %s does not match the previous checkpoint %s", i, cp.AncestorDigest, prev.Digest)
		}
	}
	return nil
}

// Load reads and validates a single checkpoint from disk.
func Load(path string) (Checkpoint, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Checkpoint{}, err
	}
	var cp Checkpoint
	if err := json.Unmarshal(data, &cp); err != nil {
		return Checkpoint{}, fmt.Errorf("parse checkpoint %s: %w", path, err)
	}
	if err := cp.Validate(); err != nil {
		return Checkpoint{}, fmt.Errorf("invalid checkpoint %s: %w", path, err)
	}
	return cp, nil
}

// LoadIfPresent reads a checkpoint, returning (nil, nil) when the file does not
// exist so a caller can treat absence as "no prior checkpoint".
func LoadIfPresent(path string) (*Checkpoint, error) {
	cp, err := Load(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	return &cp, nil
}

// Write atomically writes a checkpoint, refusing to write an invalid one.
func Write(path string, cp Checkpoint) error {
	if err := cp.Validate(); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cp, "", "  ")
	if err != nil {
		return fmt.Errorf("encode checkpoint: %w", err)
	}
	return atomicfile.WriteFile(path, append(data, '\n'), 0o644)
}

func validateDigest(field, v string) error {
	if len(v) != 64 {
		return fmt.Errorf("%s must be a 64-char hex sha256, got %q", field, v)
	}
	if _, err := hex.DecodeString(v); err != nil {
		return fmt.Errorf("%s is not valid hex: %w", field, err)
	}
	return nil
}
