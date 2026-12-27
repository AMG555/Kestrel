// Package testingwindow enforces an opt-in engagement testing schedule.
//
// When enabled, target-interacting work is permitted only inside one of the
// configured authorized windows and never inside a configured blackout window.
// Blackout windows take precedence over authorized windows. All configured
// timestamps must be explicit RFC 3339 instants with a UTC offset ("Z" or
// ±HH:MM); timestamps without an offset, dates, and other naive forms are
// rejected so a schedule cannot silently depend on the host timezone. Parsed
// instants are normalized to UTC. Start is inclusive and end is exclusive.
//
// The guard is default-off. A malformed configuration invalidates the whole
// block: no partially parsed schedule is ever used. When enabled, at least one
// authorized window is required. Evaluation fails closed if the clock yields
// the zero time.
package testingwindow

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	// MaxWindows bounds each window list to keep configuration and evaluation
	// predictable.
	MaxWindows = 256
	// MaxLabelLength bounds an optional operator label attached to a window.
	MaxLabelLength = 128
)

// Window is one configured interval. Start and End are explicit-offset RFC 3339
// timestamps. Label is optional operator context (for example a ticket or
// change reference) echoed in diagnostics and refusal messages.
type Window struct {
	Start string `yaml:"start" json:"start"`
	End   string `yaml:"end" json:"end"`
	Label string `yaml:"label,omitempty" json:"label,omitempty"`
}

// Config is the opt-in schedule configuration.
type Config struct {
	Enabled           bool     `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	AuthorizedWindows []Window `yaml:"authorized_windows,omitempty" json:"authorized_windows,omitempty"`
	BlackoutWindows   []Window `yaml:"blackout_windows,omitempty" json:"blackout_windows,omitempty"`
}

// Decision codes returned by guard evaluation.
const (
	CodeDisabled     = "disabled"
	CodeAllowed      = "allowed"
	CodeOutside      = "outside_authorized_window"
	CodeBlackout     = "blackout_window"
	CodeInvalidClock = "invalid_clock"
)

// Decision is the result of evaluating the schedule at one instant.
type Decision struct {
	Allowed      bool      `json:"allowed"`
	Enabled      bool      `json:"enabled"`
	Code         string    `json:"code"`
	Reason       string    `json:"reason"`
	EvaluatedAt  time.Time `json:"evaluated_at,omitempty"`
	NextOpen     time.Time `json:"next_open,omitempty"`
	NextClose    time.Time `json:"next_close,omitempty"`
	BlackoutEnd  time.Time `json:"blackout_end,omitempty"`
	WindowLabel  string    `json:"window_label,omitempty"`
	Authorized   int       `json:"authorized_windows"`
	BlackoutList int       `json:"blackout_windows"`
}

func (d Decision) String() string {
	if d.Reason != "" {
		return d.Reason
	}
	return d.Code
}

type compiledWindow struct {
	start time.Time
	end   time.Time
	label string
}

// Guard evaluates a compiled schedule against a clock.
type Guard struct {
	enabled    bool
	authorized []compiledWindow
	blackout   []compiledWindow
	now        func() time.Time
}

// explicitRFC3339 requires a full date-time with a seconds field and an
// explicit UTC designator or numeric offset.
var explicitRFC3339 = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$`)

// New validates the complete configuration and returns a guard. Validation
// runs even when disabled so a malformed dormant schedule cannot activate on a
// single boolean flip. A nil clock uses the current UTC time.
func New(cfg Config, now func() time.Time) (*Guard, error) {
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	authorized, err := compileWindows("authorized_windows", cfg.AuthorizedWindows)
	if err != nil {
		return nil, err
	}
	blackout, err := compileWindows("blackout_windows", cfg.BlackoutWindows)
	if err != nil {
		return nil, err
	}
	if cfg.Enabled && len(authorized) == 0 {
		return nil, fmt.Errorf("enabled testing window requires at least one authorized window")
	}
	return &Guard{
		enabled:    cfg.Enabled,
		authorized: authorized,
		blackout:   blackout,
		now:        now,
	}, nil
}

// Validate checks a configuration without retaining a guard.
func Validate(cfg Config) error {
	_, err := New(cfg, nil)
	return err
}

func compileWindows(field string, windows []Window) ([]compiledWindow, error) {
	if len(windows) > MaxWindows {
		return nil, fmt.Errorf("%s has %d entries; maximum is %d", field, len(windows), MaxWindows)
	}
	out := make([]compiledWindow, 0, len(windows))
	for i, w := range windows {
		prefix := fmt.Sprintf("%s[%d]", field, i)
		label := strings.TrimSpace(w.Label)
		if len([]rune(label)) > MaxLabelLength {
			return nil, fmt.Errorf("%s.label exceeds %d characters", prefix, MaxLabelLength)
		}
		start, err := parseExplicitInstant(w.Start)
		if err != nil {
			return nil, fmt.Errorf("%s.start: %w", prefix, err)
		}
		end, err := parseExplicitInstant(w.End)
		if err != nil {
			return nil, fmt.Errorf("%s.end: %w", prefix, err)
		}
		if !end.After(start) {
			return nil, fmt.Errorf("%s: end (%s) must be after start (%s)", prefix, end.Format(time.RFC3339Nano), start.Format(time.RFC3339Nano))
		}
		out = append(out, compiledWindow{start: start, end: end, label: label})
	}
	return out, nil
}

func parseExplicitInstant(raw string) (time.Time, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, fmt.Errorf("timestamp is required")
	}
	if !explicitRFC3339.MatchString(s) {
		return time.Time{}, fmt.Errorf("timestamp %q must be RFC 3339 with an explicit UTC offset (Z or ±HH:MM)", raw)
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("timestamp %q is not a valid RFC 3339 instant: %w", raw, err)
	}
	return t.UTC(), nil
}

// Enabled reports whether the schedule is active.
func (g *Guard) Enabled() bool {
	return g != nil && g.enabled
}

// Counts returns the number of configured authorized and blackout windows.
func (g *Guard) Counts() (authorized, blackout int) {
	if g == nil {
		return 0, 0
	}
	return len(g.authorized), len(g.blackout)
}

// Check evaluates the schedule at the guard's clock. A nil or disabled guard
// allows. An enabled guard with a missing clock fails closed.
func (g *Guard) Check() Decision {
	if g == nil || !g.enabled {
		return Decision{Allowed: true, Code: CodeDisabled, Reason: "testing window guard is disabled"}
	}
	if g.now == nil {
		return Decision{
			Allowed:      false,
			Enabled:      true,
			Code:         CodeInvalidClock,
			Reason:       "testing window clock is missing; refusing target-interacting work",
			Authorized:   len(g.authorized),
			BlackoutList: len(g.blackout),
		}
	}
	return g.CheckAt(g.now())
}

// CheckAt evaluates the schedule at an explicit instant. The instant must be a
// non-zero time; it is normalized to UTC for comparison.
func (g *Guard) CheckAt(now time.Time) Decision {
	if g == nil || !g.enabled {
		return Decision{Allowed: true, Code: CodeDisabled, Reason: "testing window guard is disabled"}
	}
	if now.IsZero() {
		return Decision{
			Allowed:      false,
			Enabled:      true,
			Code:         CodeInvalidClock,
			Reason:       "testing window clock returned the zero time; refusing target-interacting work",
			Authorized:   len(g.authorized),
			BlackoutList: len(g.blackout),
		}
	}
	at := now.UTC()
	d := Decision{
		Enabled:      true,
		EvaluatedAt:  at,
		Authorized:   len(g.authorized),
		BlackoutList: len(g.blackout),
	}

	if active, ok := g.activeBlackout(at); ok {
		d.Allowed = false
		d.Code = CodeBlackout
		d.BlackoutEnd = active.end
		d.WindowLabel = active.label
		d.NextOpen = g.nextOpen(at)
		d.Reason = fmt.Sprintf("blackout window active until %s", active.end.Format(time.RFC3339))
		if active.label != "" {
			d.Reason += fmt.Sprintf(" (%s)", active.label)
		}
		return d
	}

	if active, ok := g.activeAuthorized(at); ok {
		d.Allowed = true
		d.Code = CodeAllowed
		d.NextClose = g.nextClose(at)
		if active.label != "" {
			d.WindowLabel = active.label
		}
		d.Reason = fmt.Sprintf("inside authorized testing window until %s", active.end.Format(time.RFC3339))
		if active.label != "" {
			d.Reason += fmt.Sprintf(" (%s)", active.label)
		}
		return d
	}

	d.Allowed = false
	d.Code = CodeOutside
	d.NextOpen = g.nextOpen(at)
	if d.NextOpen.IsZero() {
		d.Reason = "outside authorized testing windows and no future authorized window is configured"
	} else {
		d.Reason = fmt.Sprintf("outside authorized testing windows; next window opens at %s", d.NextOpen.Format(time.RFC3339))
	}
	return d
}

func (g *Guard) activeAuthorized(at time.Time) (compiledWindow, bool) {
	// If windows overlap, report the one that keeps the schedule open longest.
	var best compiledWindow
	found := false
	for _, w := range g.authorized {
		if contains(w, at) && (!found || w.end.After(best.end)) {
			best = w
			found = true
		}
	}
	return best, found
}

func (g *Guard) activeBlackout(at time.Time) (compiledWindow, bool) {
	var best compiledWindow
	found := false
	for _, w := range g.blackout {
		if contains(w, at) && (!found || w.end.After(best.end)) {
			best = w
			found = true
		}
	}
	return best, found
}

func contains(w compiledWindow, at time.Time) bool {
	// Start inclusive, end exclusive.
	return !at.Before(w.start) && at.Before(w.end)
}

func (g *Guard) allowedAt(at time.Time) bool {
	if _, blackout := g.activeBlackout(at); blackout {
		return false
	}
	_, ok := g.activeAuthorized(at)
	return ok
}

// boundaries returns every unique window boundary strictly after at, sorted.
// The schedule can only change at a boundary, so the first candidate whose
// state differs from at is the exact next transition.
func (g *Guard) boundaries(after time.Time) []time.Time {
	seen := make(map[string]struct{})
	var out []time.Time
	add := func(t time.Time) {
		if !t.After(after) {
			return
		}
		key := t.UTC().Format(time.RFC3339Nano)
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		out = append(out, t)
	}
	for _, w := range g.authorized {
		add(w.start)
		add(w.end)
	}
	for _, w := range g.blackout {
		add(w.start)
		add(w.end)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Before(out[j]) })
	return out
}

func (g *Guard) nextOpen(now time.Time) time.Time {
	for _, candidate := range g.boundaries(now) {
		if g.allowedAt(candidate) {
			return candidate
		}
	}
	return time.Time{}
}

func (g *Guard) nextClose(now time.Time) time.Time {
	for _, candidate := range g.boundaries(now) {
		if !g.allowedAt(candidate) {
			return candidate
		}
	}
	return time.Time{}
}
