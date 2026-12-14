// Package artifact models the verifiable evidence an operator or an agent binds
// to a finding: the exact bytes that demonstrate, verify or support it,
// content-addressed so a report can re-verify them at export time and flag
// anything that no longer matches what was recorded.
//
// The package is a leaf: it holds the closed vocabularies, the content address
// and the verification rule, and imports nothing from the rest of Kestrel, so a
// store, a report renderer and a tool can all share one definition of what an
// artifact is and cannot drift apart on it.
package artifact

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

const (
	// MaxContentBytes bounds one artifact. A capture larger than this is refused
	// rather than silently truncated, so a recorded hash always covers the whole
	// artifact and a reader can re-derive it.
	MaxContentBytes = 64 * 1024
	// MaxNoteRunes bounds the human note attached to an artifact.
	MaxNoteRunes = 500
	// MaxRefsPerCall bounds how many artifacts one bind call may add, so a single
	// call cannot append an unbounded set.
	MaxRefsPerCall = 32
)

// Kind is the closed vocabulary of what a captured artifact is. An unknown kind
// is refused, so the store stays queryable and a renderer can branch on it.
type Kind string

// The closed kind vocabulary.
const (
	KindHTTPRequest  Kind = "http_request"
	KindHTTPResponse Kind = "http_response"
	KindCommand      Kind = "command"
	KindOutput       Kind = "output"
)

// Role is the closed vocabulary of what an artifact proves within a finding.
type Role string

// The closed role vocabulary.
const (
	// RoleBaseline is a control capture that shows normal behavior.
	RoleBaseline Role = "baseline"
	// RoleProof is the capture that demonstrates the issue.
	RoleProof Role = "proof"
	// RoleVerification is a capture produced by re-running the check.
	RoleVerification Role = "verification"
	// RoleSupporting is auxiliary context, and the default.
	RoleSupporting Role = "supporting"
)

// Origin is the closed vocabulary of who observed the bytes. It is recorded
// honestly: bytes an agent supplies are agent_reported, and only a capture
// Kestrel itself read from a recorded tool execution is machine_observed.
type Origin string

// The closed origin vocabulary.
const (
	// OriginMachineObserved is a capture Kestrel read from its own recorded state.
	OriginMachineObserved Origin = "machine_observed"
	// OriginAgentReported is a capture an agent supplied.
	OriginAgentReported Origin = "agent_reported"
)

var (
	kinds = []Kind{KindHTTPRequest, KindHTTPResponse, KindCommand, KindOutput}
	roles = []Role{RoleBaseline, RoleProof, RoleVerification, RoleSupporting}
)

// Kinds returns the closed kind vocabulary as strings, in a stable order.
func Kinds() []string {
	out := make([]string, 0, len(kinds))
	for _, k := range kinds {
		out = append(out, string(k))
	}
	return out
}

// Roles returns the closed role vocabulary as strings, in a stable order.
func Roles() []string {
	out := make([]string, 0, len(roles))
	for _, r := range roles {
		out = append(out, string(r))
	}
	return out
}

// NormalizeKind validates a kind against the closed vocabulary, lower-casing and
// trimming first. An unknown kind is an error naming the accepted set.
func NormalizeKind(s string) (Kind, error) {
	v := Kind(strings.ToLower(strings.TrimSpace(s)))
	for _, k := range kinds {
		if v == k {
			return k, nil
		}
	}
	return "", fmt.Errorf("unknown evidence kind %q (want one of: %s)", strings.TrimSpace(s), strings.Join(Kinds(), ", "))
}

// NormalizeRole validates a role, defaulting an empty value to supporting and
// lower-casing and trimming first. An unknown role is an error naming the
// accepted set.
func NormalizeRole(s string) (Role, error) {
	trimmed := strings.ToLower(strings.TrimSpace(s))
	if trimmed == "" {
		return RoleSupporting, nil
	}
	v := Role(trimmed)
	for _, r := range roles {
		if v == r {
			return v, nil
		}
	}
	return "", fmt.Errorf("unknown evidence role %q (want one of: %s)", strings.TrimSpace(s), strings.Join(Roles(), ", "))
}

// NormalizeOrigin validates an origin, defaulting an empty value to
// agent_reported and lower-casing and trimming first. An unknown origin is an
// error naming the accepted set.
func NormalizeOrigin(s string) (Origin, error) {
	switch Origin(strings.ToLower(strings.TrimSpace(s))) {
	case "":
		return OriginAgentReported, nil
	case OriginMachineObserved:
		return OriginMachineObserved, nil
	case OriginAgentReported:
		return OriginAgentReported, nil
	default:
		return "", fmt.Errorf("unknown evidence origin %q (want one of: %s, %s)", strings.TrimSpace(s), OriginMachineObserved, OriginAgentReported)
	}
}

// Hash returns the lowercase hex SHA-256 of content's bytes. It is the content
// address recorded with an artifact.
func Hash(content string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:])
}

// Verify reports whether content still hashes to want. An empty want never
// verifies, so a missing address is a failure rather than a vacuous pass.
func Verify(content, want string) bool {
	want = strings.ToLower(strings.TrimSpace(want))
	if want == "" {
		return false
	}
	return Hash(content) == want
}
