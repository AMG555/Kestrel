package config

import (
	"testing"
	"time"
)

func TestExplorationClaimLeaseDurationBounds(t *testing.T) {
	if d := (ExplorationConfig{}).ClaimLeaseDuration(); d != 0 {
		t.Fatalf("default lease = %s, want 0", d)
	}
	if d := (ExplorationConfig{ClaimLeaseSeconds: -5}).ClaimLeaseDuration(); d != 0 {
		t.Fatalf("negative lease = %s, want 0", d)
	}
	if d := (ExplorationConfig{ClaimLeaseSeconds: 90}).ClaimLeaseDuration(); d != 90*time.Second {
		t.Fatalf("90s lease = %s", d)
	}
	if d := (ExplorationConfig{ClaimLeaseSeconds: 1_000_000}).ClaimLeaseDuration(); d != 24*time.Hour {
		t.Fatalf("clamped lease = %s, want 24h", d)
	}
}
