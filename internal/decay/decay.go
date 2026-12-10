// Package decay scores how much a finding's evidence is still worth, from its
// age, as a separate signal.
//
// A pentest deliverable drifts out of date: a finding recorded months ago and
// never re-checked still reads exactly like one confirmed yesterday, so an
// operator cannot tell a live lead from a stale note. Decay attaches a
// deterministic, clock-injectable freshness score to each finding so that drift
// is visible.
//
// Two properties matter and are deliberate:
//
//   - It never changes a finding's severity, status or the agent's own
//     confidence. It is an additional signal, exactly like the machine-derived
//     reliability cap (internal/modeltier), so a reader sees the age alongside
//     the claim instead of having the claim quietly rewritten.
//   - It never removes a finding from a report. A stale finding is marked as
//     stale; only an explicit operator decision (a CI flag) may ignore it for a
//     gate decision, and even then it is still exported.
//
// Everything here is a pure function of timestamps. There is no background
// scheduler and no stored state, so the same inputs always produce the same
// score and tests can pin the clock.
package decay

import (
	"math"
	"strconv"
	"time"

	"kestrel/internal/config"
)

const (
	// DefaultHalfLifeDays is the age at which a finding's relevance score falls
	// to half. It is a deliberately gentle default: three months of decay still
	// leaves most of the score, so a slightly old finding is not written off.
	DefaultHalfLifeDays = 90
	// DefaultStaleAfterDays is the age at which a finding is reported as stale.
	// It is longer than the half-life so "stale" means genuinely unattended
	// rather than merely old.
	DefaultStaleAfterDays = 180
)

// Policy is a closed, deterministic relevance-decay policy.
type Policy struct {
	// Enabled gates every annotation. A disabled policy scores 1 and marks
	// nothing stale, so a zero-value policy is inert.
	Enabled bool
	// HalfLife is the age at which relevance halves. Zero or negative disables
	// the numeric score (it always reports 1).
	HalfLife time.Duration
	// StaleAfter is the age at or beyond which a finding is marked stale. Zero
	// or negative disables staleness marking.
	StaleAfter time.Duration
}

// FromConfig builds a policy from configuration. Decay is on by default (it is
// an annotation, not a hidden filter), with a 90-day half-life and a 180-day
// staleness threshold. A negative day count disables that part explicitly.
func FromConfig(c config.FindingRelevanceConfig) Policy {
	p := Policy{
		Enabled:    c.EnabledEffective(),
		HalfLife:   DefaultHalfLifeDays * 24 * time.Hour,
		StaleAfter: DefaultStaleAfterDays * 24 * time.Hour,
	}
	if c.HalfLifeDays != 0 {
		p.HalfLife = dayDuration(c.HalfLifeDays)
	}
	if c.StaleAfterDays != 0 {
		p.StaleAfter = dayDuration(c.StaleAfterDays)
	}
	return p
}

func dayDuration(days int) time.Duration {
	return time.Duration(days) * 24 * time.Hour
}

// Relevance returns how much of a finding's evidence value remains at now, in
// (0, 1]. A missing timestamp, a disabled policy or a non-positive half-life
// yields 1 (no decay is claimed when it cannot be computed), and a timestamp in
// the future yields 1 rather than an inflated score.
func (p Policy) Relevance(observedAt, now time.Time) float64 {
	if !p.Enabled || p.HalfLife <= 0 {
		return 1
	}
	if observedAt.IsZero() || now.IsZero() {
		return 1
	}
	age := now.Sub(observedAt)
	if age <= 0 {
		return 1
	}
	score := math.Pow(0.5, age.Hours()/p.HalfLife.Hours())
	if score > 1 {
		return 1
	}
	if score < 0 {
		return 0
	}
	return score
}

// Percent renders Relevance as a rounded 0-100 score for display and machine
// consumers.
func (p Policy) Percent(observedAt, now time.Time) int {
	return int(math.Round(p.Relevance(observedAt, now) * 100))
}

// IsStale reports whether a finding's evidence is at or past the staleness
// threshold. A missing timestamp or a disabled threshold is never stale: age
// that cannot be computed must not invent a warning.
func (p Policy) IsStale(observedAt, now time.Time) bool {
	if !p.Enabled || p.StaleAfter <= 0 {
		return false
	}
	if observedAt.IsZero() || now.IsZero() {
		return false
	}
	return now.Sub(observedAt) >= p.StaleAfter
}

// Annotates reports whether the policy attaches anything to a finding, so a
// caller can skip the work entirely when it is off.
func (p Policy) Annotates() bool {
	return p.Enabled && (p.HalfLife > 0 || p.StaleAfter > 0)
}

// Describe renders a bounded, deterministic description of the policy for a
// doctor check or a log line.
func (p Policy) Describe() string {
	if !p.Enabled {
		return "disabled"
	}
	halflife := "no score"
	if p.HalfLife > 0 {
		halflife = "half-life " + humanizeDays(p.HalfLife)
	}
	stale := "no staleness threshold"
	if p.StaleAfter > 0 {
		stale = "stale after " + humanizeDays(p.StaleAfter)
	}
	return halflife + ", " + stale
}

func humanizeDays(d time.Duration) string {
	days := int(math.Round(d.Hours() / 24))
	if days <= 0 {
		return "0d"
	}
	return strconv.Itoa(days) + "d"
}

// HumanizeDays renders a duration as a whole-day count (for example "180d"), for
// a report line or a doctor message. Non-positive durations render as "0d".
func HumanizeDays(d time.Duration) string { return humanizeDays(d) }

// Since returns the timestamp whose age measures how fresh a finding's evidence
// is: the most recent recorded change to it, falling back to its creation time
// when nothing has changed since. It returns the zero time when neither is
// known, which every annotation treats as "no claim".
func Since(updatedAt, createdAt time.Time) time.Time {
	if !updatedAt.IsZero() {
		return updatedAt
	}
	return createdAt
}
