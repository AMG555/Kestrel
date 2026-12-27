package security

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kestrel/internal/database"

	"go.uber.org/zap"
)

func newTestAuthManager(t *testing.T) (*AuthManager, *database.DB) {
	t.Helper()
	db, err := database.NewDB(filepath.Join(t.TempDir(), "auth-revocation.db"), zap.NewNop())
	if err != nil {
		if strings.Contains(err.Error(), "CGO_ENABLED=0") {
			t.Skip("skipping test: sqlite requires CGO_ENABLED=1")
		}
		t.Fatalf("NewDB: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	manager := NewAuthManager(12)
	generated, err := manager.AttachRBACStore(db)
	if err != nil {
		t.Fatalf("AttachRBACStore: %v", err)
	}
	if generated == "" {
		t.Fatal("expected generated admin password")
	}
	return manager, db
}

func TestAuthenticateAfterRevocationCutoffSameSecondIsValid(t *testing.T) {
	manager, _ := newTestAuthManager(t)
	const password = "operator-secret"
	hash, err := HashPassword(password)
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if _, err := manager.db.CreateRBACUser("revocation-user", "Revocation User", hash, true, []string{database.RBACSystemRoleOperator}); err != nil {
		t.Fatalf("CreateRBACUser: %v", err)
	}

	firstToken, _, err := manager.Authenticate("revocation-user", password)
	if err != nil {
		t.Fatalf("first Authenticate: %v", err)
	}
	if _, ok := manager.ValidateToken(firstToken); !ok {
		t.Fatal("first token should be valid before revocation")
	}

	manager.RevokeAllSessions()
	if _, ok := manager.ValidateToken(firstToken); ok {
		t.Fatal("token issued before RevokeAllSessions must be rejected")
	}

	// A login immediately after the revocation must work even though the JWT
	// iat has second granularity and the cutoff has sub-second precision.
	secondToken, _, err := manager.Authenticate("revocation-user", password)
	if err != nil {
		t.Fatalf("second Authenticate: %v", err)
	}
	session, ok := manager.ValidateToken(secondToken)
	if !ok {
		t.Fatal("token issued after RevokeAllSessions was rejected immediately")
	}
	if session.Username != "revocation-user" {
		t.Fatalf("unexpected session username %q", session.Username)
	}

	// A second revocation in the same second must invalidate the just-issued
	// token as well, and a subsequent login must still work.
	manager.RevokeAllSessions()
	if _, ok := manager.ValidateToken(secondToken); ok {
		t.Fatal("token issued before second RevokeAllSessions must be rejected")
	}
	thirdToken, _, err := manager.Authenticate("revocation-user", password)
	if err != nil {
		t.Fatalf("third Authenticate: %v", err)
	}
	if _, ok := manager.ValidateToken(thirdToken); !ok {
		t.Fatal("token issued after second RevokeAllSessions was rejected immediately")
	}
}

func TestRevocationCutoffUsesSubsecondClaim(t *testing.T) {
	manager, _ := newTestAuthManager(t)
	hash, err := HashPassword("operator-secret")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if _, err := manager.db.CreateRBACUser("cutoff-user", "Cutoff User", hash, true, []string{database.RBACSystemRoleOperator}); err != nil {
		t.Fatalf("CreateRBACUser: %v", err)
	}

	// Force the cutoff into the same second as the upcoming issue time.
	cutoff := time.Now()
	manager.mu.Lock()
	manager.globalRevocationCutoff = cutoff
	manager.mu.Unlock()

	token, _, err := manager.Authenticate("cutoff-user", "operator-secret")
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	claims, err := VerifyJWT(token, manager.JWTSecret())
	if err != nil {
		t.Fatalf("VerifyJWT: %v", err)
	}
	if claims.IssuedAtNano <= cutoff.UnixNano() {
		t.Fatalf("IssuedAtNano = %d, want > cutoff %d", claims.IssuedAtNano, cutoff.UnixNano())
	}
	if _, ok := manager.ValidateToken(token); !ok {
		t.Fatal("fresh token after same-second cutoff should validate")
	}

	// A legacy token with only second-granular iat in the cutoff second is
	// still rejected.
	legacy, err := SignJWT(JWTClaims{
		Subject:   "cutoff-user",
		Username:  "cutoff-user",
		ID:        "legacy-jti",
		IssuedAt:  cutoff.Unix(),
		ExpiresAt: time.Now().Add(time.Hour).Unix(),
	}, manager.JWTSecret())
	if err != nil {
		t.Fatalf("SignJWT: %v", err)
	}
	if _, ok := manager.ValidateToken(legacy); ok {
		t.Fatal("legacy token issued in cutoff second must be rejected")
	}

	// A future cutoff rejects a token that was just issued.
	manager.mu.Lock()
	manager.globalRevocationCutoff = time.Now().Add(2 * time.Second)
	manager.mu.Unlock()
	if _, ok := manager.ValidateToken(token); ok {
		t.Fatal("token minted before a later cutoff must be rejected")
	}
}

func TestAuthenticateDistinguishesInvalidPassword(t *testing.T) {
	manager, _ := newTestAuthManager(t)
	if _, _, err := manager.Authenticate("admin", "definitely-wrong"); !errors.Is(err, ErrInvalidPassword) {
		t.Fatalf("wrong password error = %v, want ErrInvalidPassword", err)
	}
}
