package reportcheckpoint

import (
	"path/filepath"
	"strings"
	"testing"
)

func digest(seed string) string {
	// A stable fake 64-hex digest for tests.
	h := seed + strings.Repeat("0", 64)
	return h[:64]
}

func TestNextChainsAndIsDeterministic(t *testing.T) {
	t.Parallel()
	g, err := Next(nil, 1, digest("a"))
	if err != nil {
		t.Fatalf("genesis: %v", err)
	}
	if g.Sequence != 1 || g.AncestorDigest != "" {
		t.Fatalf("genesis must be sequence 1 with no ancestor: %+v", g)
	}
	if err := g.Validate(); err != nil {
		t.Fatalf("genesis invalid: %v", err)
	}

	second, err := Next(&g, 1, digest("b"))
	if err != nil {
		t.Fatalf("second: %v", err)
	}
	if second.Sequence != 2 || second.AncestorDigest != g.Digest {
		t.Fatalf("second link wrong: %+v", second)
	}

	// Same inputs -> identical bytes (timestamp-free).
	again, err := Next(&g, 1, digest("b"))
	if err != nil {
		t.Fatal(err)
	}
	if again.Digest != second.Digest {
		t.Fatalf("checkpoint is not deterministic: %s != %s", again.Digest, second.Digest)
	}

	if err := VerifyChain([]Checkpoint{g, second}); err != nil {
		t.Fatalf("valid chain rejected: %v", err)
	}
}

func TestNextRejectsBadInputs(t *testing.T) {
	t.Parallel()
	if _, err := Next(nil, 1, "not-hex"); err == nil {
		t.Fatal("a non-hex manifest digest must be rejected")
	}
	if _, err := Next(nil, 1, strings.Repeat("z", 64)); err == nil {
		t.Fatal("a non-hex 64-char digest must be rejected")
	}

	broken := Checkpoint{Version: Version, Sequence: 2, PublicationVersion: 1, ManifestDigest: digest("a"), AncestorDigest: digest("b"), Digest: digest("c")}
	if _, err := Next(&broken, 1, digest("d")); err == nil {
		t.Fatal("extending an invalid checkpoint must fail")
	}
}

func TestVerifyChainCatchesGapsAndTamper(t *testing.T) {
	t.Parallel()
	g, _ := Next(nil, 1, digest("a"))
	s2, _ := Next(&g, 1, digest("b"))
	s3, _ := Next(&s2, 1, digest("c"))

	// A dropped middle link: the tail's ancestor no longer matches.
	if err := VerifyChain([]Checkpoint{g, s3}); err == nil {
		t.Fatal("a chain with a dropped link must fail")
	}
	// A chain that does not start at genesis.
	if err := VerifyChain([]Checkpoint{s2, s3}); err == nil {
		t.Fatal("a chain not starting at sequence 1 must fail")
	}
	// Tampering with a pinned digest breaks the self-digest.
	tampered := g
	tampered.ManifestDigest = digest("f")
	if err := VerifyChain([]Checkpoint{tampered, s2}); err == nil {
		t.Fatal("a tampered checkpoint must fail")
	}
	// Reordering is caught by the ancestor link / sequence.
	if err := VerifyChain([]Checkpoint{g, s3, s2}); err == nil {
		t.Fatal("a reordered chain must fail")
	}
	// The empty chain is not a valid lineage.
	if err := VerifyChain(nil); err == nil {
		t.Fatal("an empty chain must fail")
	}
}

func TestLoadWriteRoundTrip(t *testing.T) {
	t.Parallel()
	g, _ := Next(nil, 1, digest("a"))
	path := filepath.Join(t.TempDir(), Filename)
	if err := Write(path, g); err != nil {
		t.Fatalf("write: %v", err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if got.Digest != g.Digest {
		t.Fatalf("round-trip changed the checkpoint: %+v", got)
	}

	missing, err := LoadIfPresent(filepath.Join(t.TempDir(), Filename))
	if err != nil || missing != nil {
		t.Fatalf("absent checkpoint should be (nil, nil), got %+v, %v", missing, err)
	}

	// Writing an invalid checkpoint is refused.
	bad := g
	bad.Digest = digest("x")
	if err := Write(filepath.Join(t.TempDir(), Filename), bad); err == nil {
		t.Fatal("writing an invalid checkpoint must fail")
	}
}
