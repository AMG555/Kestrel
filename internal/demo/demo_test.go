package demo

import (
	"path/filepath"
	"strings"
	"testing"

	"go.uber.org/zap"
	"kestrel/internal/database"
	"kestrel/internal/security"
)

func TestSeedDemoProject(t *testing.T) {
	tempDB := filepath.Join(t.TempDir(), "demo_test.db")
	db, err := database.NewDB(tempDB, zap.NewNop())
	if err != nil {
		if strings.Contains(err.Error(), "CGO_ENABLED=0") {
			t.Skip("skipping test in CGO_ENABLED=0 environment")
		}
		t.Fatalf("failed to create test db: %v", err)
	}
	defer db.Close()

	secret := []byte("super-secret-jwt-key-for-testing-only-1234")
	details, err := SeedDemoProject(db, secret, "http://127.0.0.1:8080")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if details == nil {
		t.Fatal("expected non-nil demo details")
	}
	if details.ProjectID != "proj-demo-juiceshop" {
		t.Errorf("expected project ID 'proj-demo-juiceshop', got %s", details.ProjectID)
	}
	if details.AdminToken == "" {
		t.Error("expected non-empty admin token")
	}
	if !strings.HasPrefix(details.DirectLoginURL, "http://127.0.0.1:8080/?token=") {
		t.Errorf("unexpected direct login URL: %s", details.DirectLoginURL)
	}

	// Verify project exists in DB
	proj, err := db.GetProject("proj-demo-juiceshop")
	if err != nil || proj == nil {
		t.Fatalf("expected project to exist in db: %v", err)
	}

	// Verify vulnerabilities exist
	vulns, err := db.ListVulnerabilities(50, 0, database.VulnerabilityListFilter{ProjectID: "proj-demo-juiceshop"})
	if err != nil || len(vulns) < 3 {
		t.Fatalf("expected at least 3 vulnerabilities, got %d (err: %v)", len(vulns), err)
	}
}

// TestSeedDemoProjectPinsAdvertisedAdminPassword pins the demo's promise: the
// credential its banner advertises must actually authenticate. The application
// bootstraps the built-in admin with a randomly generated password while it is
// being constructed, and that runs before the demo seeds anything, so a demo
// that only creates the admin when it is missing would leave the random
// password in place and the advertised one would fail even though the banner
// printed it.
func TestSeedDemoProjectPinsAdvertisedAdminPassword(t *testing.T) {
	tempDB := filepath.Join(t.TempDir(), "demo_admin_test.db")
	db, err := database.NewDB(tempDB, zap.NewNop())
	if err != nil {
		if strings.Contains(err.Error(), "CGO_ENABLED=0") {
			t.Skip("skipping test in CGO_ENABLED=0 environment")
		}
		t.Fatalf("failed to create test db: %v", err)
	}
	defer db.Close()

	// Stand in for the application's own startup bootstrap: an admin account
	// already exists, carrying a password nobody advertises.
	randomHash, err := security.HashPassword("some-random-generated-password")
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	if err := db.BootstrapRBAC(randomHash, security.PermissionCatalog); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}

	details, err := SeedDemoProject(db, []byte("super-secret-jwt-key-for-testing-only-1234"), "http://127.0.0.1:8080")
	if err != nil {
		t.Fatalf("SeedDemoProject: %v", err)
	}
	if details == nil || details.AdminUsername == "" || details.AdminPassword == "" {
		t.Fatal("expected advertised admin credentials")
	}

	user, err := db.GetRBACUserByUsername(details.AdminUsername)
	if err != nil || user == nil {
		t.Fatalf("admin user missing: %v", err)
	}
	if !security.VerifyPasswordHash(details.AdminPassword, user.PasswordHash) {
		t.Fatal("the advertised demo password does not authenticate")
	}
	if security.VerifyPasswordHash("some-random-generated-password", user.PasswordHash) {
		t.Fatal("the generated startup password must no longer work")
	}
	if user.MustChangePassword {
		t.Fatal("a public demo must not force a password change on login")
	}
}
