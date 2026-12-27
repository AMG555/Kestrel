package testingwindow

import (
	"strings"
	"testing"
	"time"
)

func mustTime(t *testing.T, raw string) time.Time {
	t.Helper()
	parsed, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		t.Fatalf("parse %q: %v", raw, err)
	}
	return parsed
}

func mustGuard(t *testing.T, cfg Config, now time.Time) *Guard {
	t.Helper()
	g, err := New(cfg, func() time.Time { return now })
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return g
}

func TestDisabledGuardAllowsEvenWithWindows(t *testing.T) {
	g := mustGuard(t, Config{
		Enabled:           false,
		AuthorizedWindows: []Window{{Start: "2026-01-01T09:00:00Z", End: "2026-01-01T17:00:00Z"}},
	}, mustTime(t, "2026-01-01T20:00:00Z"))
	if g.Enabled() {
		t.Fatal("disabled guard reported enabled")
	}
	d := g.Check()
	if !d.Allowed || d.Code != CodeDisabled {
		t.Fatalf("disabled guard decision = %+v", d)
	}
	// A nil guard is also allow-all.
	var nilGuard *Guard
	if d := nilGuard.Check(); !d.Allowed || d.Code != CodeDisabled {
		t.Fatalf("nil guard decision = %+v", d)
	}
}

func TestValidationRejectsMalformedSchedules(t *testing.T) {
	cases := map[string]Config{
		"enabled without authorized": {
			Enabled:         true,
			BlackoutWindows: []Window{{Start: "2026-01-01T10:00:00Z", End: "2026-01-01T11:00:00Z"}},
		},
		"naive authorized start": {
			Enabled:           true,
			AuthorizedWindows: []Window{{Start: "2026-01-01T09:00:00", End: "2026-01-01T17:00:00Z"}},
		},
		"date only": {
			Enabled:           true,
			AuthorizedWindows: []Window{{Start: "2026-01-01", End: "2026-01-02T00:00:00Z"}},
		},
		"missing seconds": {
			Enabled:           true,
			AuthorizedWindows: []Window{{Start: "2026-01-01T09:00Z", End: "2026-01-01T17:00:00Z"}},
		},
		"space instead of T": {
			Enabled:           true,
			AuthorizedWindows: []Window{{Start: "2026-01-01 09:00:00Z", End: "2026-01-01T17:00:00Z"}},
		},
		"invalid month": {
			Enabled:           true,
			AuthorizedWindows: []Window{{Start: "2026-13-01T09:00:00Z", End: "2026-12-02T17:00:00Z"}},
		},
		"end equals start": {
			Enabled:           true,
			AuthorizedWindows: []Window{{Start: "2026-01-01T09:00:00Z", End: "2026-01-01T09:00:00Z"}},
		},
		"end before start across offsets": {
			Enabled:           true,
			AuthorizedWindows: []Window{{Start: "2026-01-01T10:00:00+02:00", End: "2026-01-01T07:00:00Z"}},
		},
		"malformed blackout invalidates whole block": {
			Enabled:           true,
			AuthorizedWindows: []Window{{Start: "2026-01-01T09:00:00Z", End: "2026-01-01T17:00:00Z"}},
			BlackoutWindows:   []Window{{Start: "2026-01-01T12:00:00", End: "2026-01-01T13:00:00Z"}},
		},
		"label too long": {
			Enabled:           true,
			AuthorizedWindows: []Window{{Start: "2026-01-01T09:00:00Z", End: "2026-01-01T17:00:00Z", Label: strings.Repeat("x", MaxLabelLength+1)}},
		},
		"empty timestamp": {
			Enabled:           true,
			AuthorizedWindows: []Window{{Start: "", End: "2026-01-01T17:00:00Z"}},
		},
	}
	for name, cfg := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := New(cfg, nil); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}

	// Malformed entries are rejected even while the feature is disabled.
	if _, err := New(Config{
		Enabled:           false,
		AuthorizedWindows: []Window{{Start: "2026-01-01T09:00:00", End: "2026-01-01T17:00:00Z"}},
	}, nil); err == nil {
		t.Fatal("dormant malformed schedule was accepted")
	}

	many := make([]Window, MaxWindows+1)
	for i := range many {
		many[i] = Window{Start: "2026-01-01T09:00:00Z", End: "2026-01-01T10:00:00Z"}
	}
	if _, err := New(Config{Enabled: true, AuthorizedWindows: many}, nil); err == nil {
		t.Fatal("window list over the cap was accepted")
	}
}

func TestBoundariesInclusiveStartExclusiveEnd(t *testing.T) {
	g := mustGuard(t, Config{
		Enabled:           true,
		AuthorizedWindows: []Window{{Start: "2026-01-01T09:00:00Z", End: "2026-01-01T17:00:00Z", Label: "engagement-1"}},
	}, mustTime(t, "2026-01-01T08:59:59Z"))

	before := g.CheckAt(mustTime(t, "2026-01-01T08:59:59Z"))
	if before.Allowed || before.Code != CodeOutside {
		t.Fatalf("one second before open = %+v", before)
	}
	if before.NextOpen != mustTime(t, "2026-01-01T09:00:00Z") {
		t.Fatalf("next open = %s", before.NextOpen)
	}

	atStart := g.CheckAt(mustTime(t, "2026-01-01T09:00:00Z"))
	if !atStart.Allowed || atStart.Code != CodeAllowed {
		t.Fatalf("at start should be allowed: %+v", atStart)
	}
	if atStart.WindowLabel != "engagement-1" || !strings.Contains(atStart.Reason, "engagement-1") {
		t.Fatalf("label not surfaced: %+v", atStart)
	}
	if atStart.NextClose != mustTime(t, "2026-01-01T17:00:00Z") {
		t.Fatalf("next close = %s", atStart.NextClose)
	}

	atEnd := g.CheckAt(mustTime(t, "2026-01-01T17:00:00Z"))
	if atEnd.Allowed || atEnd.Code != CodeOutside {
		t.Fatalf("at end should not be allowed: %+v", atEnd)
	}
	if !atEnd.NextOpen.IsZero() {
		t.Fatalf("no future window should have zero next open, got %s", atEnd.NextOpen)
	}
	if !strings.Contains(atEnd.Reason, "no future authorized window") {
		t.Fatalf("reason = %q", atEnd.Reason)
	}
}

func TestTimezoneOffsetsNormalizeToUTC(t *testing.T) {
	// 10:00+02:00 == 08:00Z, 19:00+02:00 == 17:00Z.
	g := mustGuard(t, Config{
		Enabled:           true,
		AuthorizedWindows: []Window{{Start: "2026-01-01T10:00:00+02:00", End: "2026-01-01T19:00:00+02:00"}},
	}, mustTime(t, "2026-01-01T08:00:00Z"))
	if d := g.Check(); !d.Allowed {
		t.Fatalf("offset window should normalize to 08:00-17:00Z: %+v", d)
	}
	if d := g.CheckAt(mustTime(t, "2026-01-01T07:59:59Z")); d.Allowed {
		t.Fatalf("before normalized start should be closed: %+v", d)
	}
	if d := g.CheckAt(mustTime(t, "2026-01-01T17:00:00Z")); d.Allowed {
		t.Fatalf("at normalized end should be closed: %+v", d)
	}
}

func TestBlackoutPrecedenceAndNextOpen(t *testing.T) {
	cfg := Config{
		Enabled: true,
		AuthorizedWindows: []Window{
			{Start: "2026-01-01T09:00:00Z", End: "2026-01-01T17:00:00Z"},
			{Start: "2026-01-02T09:00:00Z", End: "2026-01-02T17:00:00Z"},
		},
		BlackoutWindows: []Window{
			{Start: "2026-01-01T12:00:00Z", End: "2026-01-01T13:00:00Z", Label: "deploy freeze"},
			{Start: "2026-01-01T12:30:00Z", End: "2026-01-01T14:00:00Z", Label: "overlapping maintenance"},
		},
	}
	g := mustGuard(t, cfg, mustTime(t, "2026-01-01T10:00:00Z"))

	beforeBlackout := g.CheckAt(mustTime(t, "2026-01-01T11:59:59Z"))
	if !beforeBlackout.Allowed {
		t.Fatalf("just before blackout should be allowed: %+v", beforeBlackout)
	}
	if beforeBlackout.NextClose != mustTime(t, "2026-01-01T12:00:00Z") {
		t.Fatalf("next close should be blackout start, got %s", beforeBlackout.NextClose)
	}

	atBlackoutStart := g.CheckAt(mustTime(t, "2026-01-01T12:00:00Z"))
	if atBlackoutStart.Allowed || atBlackoutStart.Code != CodeBlackout {
		t.Fatalf("blackout start should be blocked: %+v", atBlackoutStart)
	}
	if atBlackoutStart.BlackoutEnd != mustTime(t, "2026-01-01T13:00:00Z") {
		t.Fatalf("blackout end = %s, want first active blackout end", atBlackoutStart.BlackoutEnd)
	}
	// Next open must skip both overlapping blackouts and land at the latest end.
	if atBlackoutStart.NextOpen != mustTime(t, "2026-01-01T14:00:00Z") {
		t.Fatalf("next open = %s, want 14:00Z", atBlackoutStart.NextOpen)
	}
	if !strings.Contains(atBlackoutStart.Reason, "deploy freeze") {
		t.Fatalf("blackout reason = %q", atBlackoutStart.Reason)
	}

	overlap := g.CheckAt(mustTime(t, "2026-01-01T12:30:00Z"))
	if overlap.Allowed || overlap.Code != CodeBlackout {
		t.Fatalf("overlapping blackout should stay blocked: %+v", overlap)
	}
	if overlap.BlackoutEnd != mustTime(t, "2026-01-01T14:00:00Z") {
		t.Fatalf("overlap blackout end = %s, want latest overlapping end", overlap.BlackoutEnd)
	}
	if !strings.Contains(overlap.Reason, "overlapping maintenance") {
		t.Fatalf("overlap reason = %q", overlap.Reason)
	}

	atBlackoutEnd := g.CheckAt(mustTime(t, "2026-01-01T14:00:00Z"))
	if !atBlackoutEnd.Allowed {
		t.Fatalf("blackout end is exclusive; should reopen: %+v", atBlackoutEnd)
	}

	// A blackout that covers the remainder of today's window pushes next open
	// to tomorrow's authorized window.
	longBlackout := mustGuard(t, Config{
		Enabled:           true,
		AuthorizedWindows: cfg.AuthorizedWindows,
		BlackoutWindows:   []Window{{Start: "2026-01-01T12:00:00Z", End: "2026-01-01T20:00:00Z"}},
	}, mustTime(t, "2026-01-01T12:00:00Z"))
	d := longBlackout.CheckAt(mustTime(t, "2026-01-01T12:00:00Z"))
	if d.NextOpen != mustTime(t, "2026-01-02T09:00:00Z") {
		t.Fatalf("next open across blackout = %s, want next day 09:00Z", d.NextOpen)
	}
}

func TestBlackoutOutsideAuthorizedTakesPrecedence(t *testing.T) {
	g := mustGuard(t, Config{
		Enabled:           true,
		AuthorizedWindows: []Window{{Start: "2026-01-01T09:00:00Z", End: "2026-01-01T17:00:00Z"}},
		BlackoutWindows:   []Window{{Start: "2026-01-01T18:00:00Z", End: "2026-01-01T19:00:00Z"}},
	}, mustTime(t, "2026-01-01T18:30:00Z"))
	d := g.Check()
	if d.Allowed || d.Code != CodeBlackout {
		t.Fatalf("blackout outside authorized window should report blackout code: %+v", d)
	}
	if !d.NextOpen.IsZero() {
		t.Fatalf("no future authorized window should mean zero next open: %s", d.NextOpen)
	}
}

func TestAdjacentAuthorizedWindowsStayOpen(t *testing.T) {
	g := mustGuard(t, Config{
		Enabled: true,
		AuthorizedWindows: []Window{
			{Start: "2026-01-01T09:00:00Z", End: "2026-01-01T12:00:00Z"},
			{Start: "2026-01-01T12:00:00Z", End: "2026-01-01T15:00:00Z"},
		},
	}, mustTime(t, "2026-01-01T10:00:00Z"))
	d := g.CheckAt(mustTime(t, "2026-01-01T10:00:00Z"))
	if !d.Allowed {
		t.Fatalf("adjacent windows should be open: %+v", d)
	}
	if d.NextClose != mustTime(t, "2026-01-01T15:00:00Z") {
		t.Fatalf("adjacent windows should remain open until final end, next close=%s", d.NextClose)
	}
}

func TestZeroClockAndMissingClockFailClosed(t *testing.T) {
	g, err := New(Config{
		Enabled:           true,
		AuthorizedWindows: []Window{{Start: "2026-01-01T09:00:00Z", End: "2026-01-01T17:00:00Z"}},
	}, func() time.Time { return time.Time{} })
	if err != nil {
		t.Fatal(err)
	}
	d := g.Check()
	if d.Allowed || d.Code != CodeInvalidClock {
		t.Fatalf("zero clock should fail closed: %+v", d)
	}
	if !strings.Contains(d.Reason, "zero time") {
		t.Fatalf("reason = %q", d.Reason)
	}

	// A zero-value enabled guard has no clock and must also fail closed.
	zero := &Guard{enabled: true}
	d = zero.Check()
	if d.Allowed || d.Code != CodeInvalidClock {
		t.Fatalf("guard with nil clock should fail closed: %+v", d)
	}

	// CheckAt refuses the zero time too.
	d = g.CheckAt(time.Time{})
	if d.Allowed || d.Code != CodeInvalidClock {
		t.Fatalf("CheckAt(zero) should fail closed: %+v", d)
	}
}

func TestCounts(t *testing.T) {
	g := mustGuard(t, Config{
		Enabled:           true,
		AuthorizedWindows: []Window{{Start: "2026-01-01T09:00:00Z", End: "2026-01-01T17:00:00Z"}},
		BlackoutWindows:   []Window{{Start: "2026-01-01T12:00:00Z", End: "2026-01-01T13:00:00Z"}},
	}, mustTime(t, "2026-01-01T10:00:00Z"))
	a, b := g.Counts()
	if a != 1 || b != 1 {
		t.Fatalf("counts = %d,%d", a, b)
	}
	var nilGuard *Guard
	if a, b := nilGuard.Counts(); a != 0 || b != 0 {
		t.Fatalf("nil counts = %d,%d", a, b)
	}
}

func TestDecisionString(t *testing.T) {
	d := Decision{Code: CodeOutside, Reason: "closed"}
	if d.String() != "closed" {
		t.Fatalf("String = %q", d.String())
	}
	d.Reason = ""
	if d.String() != CodeOutside {
		t.Fatalf("String without reason = %q", d.String())
	}
}
