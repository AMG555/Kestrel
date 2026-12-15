package webhook

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"strings"
)

// SignatureHeader carries the HMAC-SHA256 of the request body under the
// channel's signing secret, so a receiver can prove a delivery came from this
// Kestrel (and that its bytes were not altered in transit) without trusting the
// network between them. The value is "sha256=<lowercase hex>".
const SignatureHeader = "X-Kestrel-Signature-256"

// Sign returns the signature header value for body under secret. An empty
// secret returns "" so the caller omits the header and delivers unsigned rather
// than emitting a signature that proves nothing.
func Sign(secret string, body []byte) string {
	if secret == "" {
		return ""
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// Verify reports whether header is a valid signature for body under secret,
// compared in constant time. An empty secret or header never verifies — a
// missing signature is a failure, not a vacuous pass — so a receiver that wires
// this in fails closed when a delivery arrives unsigned.
func Verify(secret string, body []byte, header string) bool {
	if secret == "" || header == "" {
		return false
	}
	want := Sign(secret, body)
	return subtle.ConstantTimeCompare([]byte(want), []byte(strings.TrimSpace(header))) == 1
}
