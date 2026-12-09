package report

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"kestrel/internal/database"
)

// PoC redaction ("describe, don't embed").
//
// A finished assessment is often shared — attached to a ticket, forwarded to a
// vendor, or committed alongside a CI run. A SARIF log that embeds the literal
// exploit payload (the injection string, the reverse-shell body, the credential
// captured in the evidence) turns a scanner artifact into a weapon: anyone who
// can read the log can replay the exploit against the target. Redaction replaces
// the free-text PoC with a short description plus a content digest, so the
// finding is still triageable and the omitted text can be correlated against the
// copy held in Kestrel, without shipping the payload itself.

// poCOmittedPlaceholder is the human-readable stand-in for redacted PoC text.
const poCOmittedPlaceholder = "[PoC omitted by policy; full evidence is available in Kestrel]"

// omitPoC reports whether a piece of PoC-bearing text is worth redacting. Empty
// and trivially short strings carry no payload and are left untouched so a
// redacted log stays readable.
func omitPoC(s string) bool {
	return len(strings.TrimSpace(s)) >= 16
}

// RedactPoC replaces PoC-bearing free text with a fixed placeholder and returns
// the SHA-256 digest and size of everything that was removed. It hashes the
// original fields (never the placeholder), so two redacted copies of the same
// finding share a digest and can be matched. Callers keep reporting the finding;
// only the payload text is withheld.
func RedactPoC(v *database.Vulnerability) (evidence, repro, digest string, omittedBytes int) {
	if v == nil {
		return "", "", "", 0
	}

	h := sha256.New()
	wrote := false

	maybeOmit := func(field string) (string, int) {
		if !omitPoC(field) {
			return field, 0
		}
		h.Write([]byte(field))
		wrote = true
		return poCOmittedPlaceholder, len(field)
	}

	evidence, n1 := maybeOmit(v.Evidence)
	repro, n2 := maybeOmit(v.ReproSteps)
	omittedBytes = n1 + n2

	if wrote {
		digest = hex.EncodeToString(h.Sum(nil))
	}
	return evidence, repro, digest, omittedBytes
}
