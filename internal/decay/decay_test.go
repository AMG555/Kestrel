package decay

import (
	"testing"
	"time"

	"kestrel/internal/config"
)

func TestRelevanceHalfLife(t *testing.T) {
	p := Policy{Enabled: true, HalfLife: 90 * 24 * time.Hour}
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	cases := []struct {
		name string
		age  time.Duration
		want float64
	}{
		{"fresh", 0, 1},
		{"one half-life", 90 * 24 * time.Hour, 0.5},
		{"two half-lives", 180 * 24 * time.Hour, 0.25},
		{"a fraction of a half-life", 45 * 24 * time.Hour, 0.70710678},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := p.Relevance(base, base.Add(tc.age))
			if diff := got - tc.want; diff > 1e-6 || diff < -1e-6 {
				t.Fatalf("Relevance = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestRelevanceNeverInflatesOrClaimsWhenUnknown(t *testing.T) {
	p := Policy{Enabled: true, HalfLife: 90 * 24 * time.Hour}
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

	// A timestamp in the future must not produce a score above 1.
	if got := p.Relevance(now.Add(48*time.Hour), now); got != 1 {
		t.Fatalf("future timestamp: Relevance = %v, want 1", got)
	}
	// A missing timestamp means no claim can be made; report 1, not 0.
	if got := p.Relevance(time.Time{}, now); got != 1 {
		t.Fatalf("zero observedAt: Relevance = %v, want 1", got)
	}
	if got := p.Relevance(now, time.Time{}); got != 1 {
		t.Fatalf("zero now: Relevance = %v, want 1", got)
	}
	// A disabled policy is inert.
	off := Policy{}
	if got := off.Relevance(now.Add(-1000*24*time.Hour), now); got != 1 {
		t.Fatalf("disabled policy: Relevance = %v, want 1", got)
	}
	// A non-positive half-life disables the numeric score.
	noScore := Policy{Enabled: true, HalfLife: 0}
	if got := noScore.Relevance(now.Add(-1000*24*time.Hour), now); got != 1 {
		t.Fatalf("zero half-life: Relevance = %v, want 1", got)
	}
}

func TestIsStale(t *testing.T) {
	p := Policy{Enabled: true, HalfLife: 90 * 24 * time.Hour, StaleAfter: 180 * 24 * time.Hour}
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

	if p.IsStale(now.Add(-179*24*time.Hour), now) {
		t.Fatal("a finding one day under the threshold must not be stale")
	}
	if !p.IsStale(now.Add(-180*24*time.Hour), now) {
		t.Fatal("a finding exactly at the threshold must be stale")
	}
	if p.IsStale(time.Time{}, now) {
		t.Fatal("a missing timestamp must never invent staleness")
	}
	// Disabled or zero threshold is never stale.
	if (Policy{}).IsStale(now.Add(-10000*24*time.Hour), now) {
		t.Fatal("disabled policy must never mark stale")
	}
	if (Policy{Enabled: true, HalfLife: time.Hour}).IsStale(now.Add(-10000*24*time.Hour), now) {
		t.Fatal("zero staleness threshold must never mark stale")
	}
}

func TestPercentAndAnnotates(t *testing.T) {
	p := Policy{Enabled: true, HalfLife: 90 * 24 * time.Hour, StaleAfter: 180 * 24 * time.Hour}
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	if got := p.Percent(now, now); got != 100 {
		t.Fatalf("Percent(fresh) = %d, want 100", got)
	}
	if got := p.Percent(now.Add(-90*24*time.Hour), now); got != 50 {
		t.Fatalf("Percent(one half-life) = %d, want 50", got)
	}
	if !p.Annotates() {
		t.Fatal("a configured policy annotates")
	}
	if (Policy{}).Annotates() {
		t.Fatal("a zero policy annotates nothing")
	}
	if (Policy{Enabled: true}).Annotates() {
		t.Fatal("a policy with neither score nor threshold annotates nothing")
	}
}

func TestFromConfigDefaultsAndOverrides(t *testing.T) {
	def := FromConfig(config.FindingRelevanceConfig{})
	if !def.Enabled || def.HalfLife != DefaultHalfLifeDays*24*time.Hour || def.StaleAfter != DefaultStaleAfterDays*24*time.Hour {
		t.Fatalf("defaults wrong: %+v", def)
	}

	off := false
	disabled := FromConfig(config.FindingRelevanceConfig{Enabled: &off})
	if disabled.Enabled {
		t.Fatal("enabled:false must disable the policy")
	}
	if disabled.Annotates() {
		t.Fatal("a disabled policy must not annotate")
	}

	custom := FromConfig(config.FindingRelevanceConfig{HalfLifeDays: 30, StaleAfterDays: 60})
	if custom.HalfLife != 30*24*time.Hour || custom.StaleAfter != 60*24*time.Hour {
		t.Fatalf("overrides wrong: %+v", custom)
	}

	neg := FromConfig(config.FindingRelevanceConfig{HalfLifeDays: -1, StaleAfterDays: -1})
	if neg.HalfLife > 0 || neg.StaleAfter > 0 {
		t.Fatalf("a negative day count must disable that part: %+v", neg)
	}
	if neg.Annotates() {
		t.Fatal("a fully negative policy annotates nothing")
	}
}

func TestDescribe(t *testing.T) {
	if got := (Policy{}).Describe(); got != "disabled" {
		t.Fatalf("Describe(off) = %q", got)
	}
	p := Policy{Enabled: true, HalfLife: 90 * 24 * time.Hour, StaleAfter: 180 * 24 * time.Hour}
	if got := p.Describe(); got != "half-life 90d, stale after 180d" {
		t.Fatalf("Describe = %q", got)
	}
}

func TestSincePrefersUpdated(t *testing.T) {
	created := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	updated := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	if got := Since(updated, created); !got.Equal(updated) {
		t.Fatalf("Since with updated = %v, want %v", got, updated)
	}
	if got := Since(time.Time{}, created); !got.Equal(created) {
		t.Fatalf("Since without updated = %v, want %v", got, created)
	}
	if got := Since(time.Time{}, time.Time{}); !got.IsZero() {
		t.Fatalf("Since with neither = %v, want zero", got)
	}
}
