// Package scanmode implements Kestrel's scan-depth tiers: one closed vocabulary
// (quick, standard, deep, diff) that maps to a small, explicit set of run
// knobs, so "run this fast for CI" and "run this deep for the client" are named
// choices rather than a handful of numbers an operator has to remember.
//
// A tier is a *layer over the configured values*, not a replacement config. It
// only owns three knobs — the agent iteration ceiling, the per-tool execution
// timeout and the plan-execute outer loop bound — and it moves each one toward
// the tier: quick (and diff) impose a ceiling, deep imposes a floor, and
// standard owns nothing. A value an operator set more tightly than the tier asks
// is therefore left alone rather than overwritten in either direction, and every
// move is returned as a Change so the tier is never applied silently.
package scanmode

import (
	"fmt"
	"strings"

	"kestrel/internal/config"
)

// Mode is a scan-depth tier. The set is closed.
type Mode string

const (
	// Quick is the fast CI tier: a ceiling on iterations, tool time and the
	// plan-execute loop.
	Quick Mode = "quick"
	// Standard applies no override; the configured values are the tier.
	Standard Mode = "standard"
	// Deep is the client tier: a floor under the same knobs, so a run is
	// allowed to spend long enough to be thorough.
	Deep Mode = "deep"
	// Diff is quick depth restricted to a changed surface; it requires the
	// caller to enforce a scope file (see Tier.RequiresScope).
	Diff Mode = "diff"
)

// defaultMaxIterations mirrors multiagent's fallback so a zero value is compared
// as the iteration ceiling the runtime would actually use.
const defaultMaxIterations = 3000

// defaultLoopIterations mirrors Eino's default plan-execute outer loop bound
// used when the configured value is zero.
const defaultLoopIterations = 10

// Change records one knob a tier moved.
type Change struct {
	// Key is the dotted yaml path of the knob.
	Key string `json:"key"`
	// From and To are the old and new values, formatted for a human.
	From string `json:"from"`
	To   string `json:"to"`
	// Why explains the move in one sentence.
	Why string `json:"why,omitempty"`
}

// String renders a change as "key: from -> to".
func (c Change) String() string {
	return fmt.Sprintf("%s: %s -> %s", c.Key, c.From, c.To)
}

// Tier is the definition of one depth tier.
type Tier struct {
	Mode Mode
	// MaxIterationsCeiling caps agent.max_iterations (0 = no cap).
	MaxIterationsCeiling int
	// MaxIterationsFloor raises agent.max_iterations to at least this (0 = no floor).
	MaxIterationsFloor int
	// ToolTimeoutCeilingMinutes caps agent.tool_timeout_minutes; a configured 0
	// (unlimited) is treated as unbounded and so is capped too.
	ToolTimeoutCeilingMinutes int
	// ToolTimeoutFloorMinutes raises agent.tool_timeout_minutes to at least
	// this; a configured 0 (unlimited) already exceeds any floor and is kept.
	ToolTimeoutFloorMinutes int
	// LoopCeiling caps multi_agent.plan_execute_loop_max_iterations.
	LoopCeiling int
	// LoopFloor raises multi_agent.plan_execute_loop_max_iterations.
	LoopFloor int
	// RequiresScope is true when the tier is only meaningful against an
	// enforced scope; the caller must check it (the resolver cannot).
	RequiresScope bool
	// Summary is a one-line human description.
	Summary string
}

var tiers = []Tier{
	{
		Mode:                      Quick,
		MaxIterationsCeiling:      200,
		ToolTimeoutCeilingMinutes: 2,
		LoopCeiling:               4,
		Summary:                   "fast CI tier: ceilings on iterations, per-tool time and the plan-execute loop",
	},
	{
		Mode:    Standard,
		Summary: "no override: the configured values are the tier",
	},
	{
		Mode:                    Deep,
		MaxIterationsFloor:      2000,
		ToolTimeoutFloorMinutes: 30,
		LoopFloor:               25,
		Summary:                 "client tier: floors under iterations, per-tool time and the plan-execute loop",
	},
	{
		Mode:                      Diff,
		MaxIterationsCeiling:      200,
		ToolTimeoutCeilingMinutes: 2,
		LoopCeiling:               4,
		RequiresScope:             true,
		Summary:                   "quick depth restricted to a changed surface; requires an enforced scope file",
	},
}

// All returns the tiers in presentation order.
func All() []Tier {
	out := make([]Tier, len(tiers))
	copy(out, tiers)
	return out
}

// Lookup returns the tier for mode.
func Lookup(m Mode) (Tier, bool) {
	for _, t := range tiers {
		if t.Mode == m {
			return t, true
		}
	}
	return Tier{}, false
}

// Parse normalizes a mode name. An empty string is Standard, and matching is
// case-insensitive (an operator may write `Quick`).
func Parse(s string) (Mode, error) {
	norm := Mode(strings.ToLower(strings.TrimSpace(s)))
	if norm == "" {
		return Standard, nil
	}
	if _, ok := Lookup(norm); ok {
		return norm, nil
	}
	return "", fmt.Errorf("unknown scan mode %q (want: %s)", s, strings.Join(names(), ", "))
}

// Names returns the mode names in presentation order.
func Names() []string { return names() }

func names() []string {
	out := make([]string, 0, len(tiers))
	for _, t := range tiers {
		out = append(out, string(t.Mode))
	}
	return out
}

// IsDepth reports whether mode is one of the three depth tiers (quick, standard,
// deep) that need no scope. Diff is deliberately excluded.
func IsDepth(m Mode) bool {
	switch m {
	case Quick, Standard, Deep:
		return true
	default:
		return false
	}
}

// Resolve applies the tier for mode to cfg in place and returns every knob it
// changed, in a stable order. cfg must be a config the caller owns — the
// server's start-up config, or a per-run copy — because Resolve only narrows or
// widens values; it never restores an earlier state. Resolve does not check
// RequiresScope: that is the caller's job, since only the caller knows whether a
// scope is enforced.
func Resolve(m Mode, cfg *config.Config) ([]Change, error) {
	tier, ok := Lookup(m)
	if !ok {
		return nil, fmt.Errorf("unknown scan mode %q (want: %s)", m, strings.Join(names(), ", "))
	}
	if cfg == nil {
		return nil, fmt.Errorf("scanmode: nil config")
	}

	var changes []Change
	if c, ok := applyCeilingFloor(
		"agent.max_iterations",
		cfg.Agent.MaxIterations, defaultMaxIterations,
		tier.MaxIterationsCeiling, tier.MaxIterationsFloor,
		func(v int) { cfg.Agent.MaxIterations = v },
	); ok {
		changes = append(changes, c)
	}
	if c, ok := applyTimeout(
		"agent.tool_timeout_minutes",
		cfg.Agent.ToolTimeoutMinutes,
		tier.ToolTimeoutCeilingMinutes, tier.ToolTimeoutFloorMinutes,
		func(v int) { cfg.Agent.ToolTimeoutMinutes = v },
	); ok {
		changes = append(changes, c)
	}
	if c, ok := applyCeilingFloor(
		"multi_agent.plan_execute_loop_max_iterations",
		cfg.MultiAgent.PlanExecuteLoopMaxIterations, defaultLoopIterations,
		tier.LoopCeiling, tier.LoopFloor,
		func(v int) { cfg.MultiAgent.PlanExecuteLoopMaxIterations = v },
	); ok {
		changes = append(changes, c)
	}
	return changes, nil
}

// applyCeilingFloor moves a plain positive knob toward its tier bound. A
// configured value <= 0 is compared as fallback (the value the runtime would use
// instead), so a zero never defeats a ceiling. It reports whether it changed
// anything.
func applyCeilingFloor(key string, value, fallback, ceiling, floor int, set func(int)) (Change, bool) {
	effective := value
	if effective <= 0 {
		effective = fallback
	}
	switch {
	case ceiling > 0 && effective > ceiling:
		set(ceiling)
		return Change{Key: key, From: itoa(effective), To: itoa(ceiling), Why: "capped by the tier"}, true
	case floor > 0 && effective < floor:
		set(floor)
		return Change{Key: key, From: itoa(effective), To: itoa(floor), Why: "raised to the tier floor"}, true
	default:
		return Change{}, false
	}
}

// applyTimeout moves agent.tool_timeout_minutes, whose zero value means
// "unlimited" rather than "default": an unlimited value is capped by a ceiling
// but already exceeds any floor.
func applyTimeout(key string, value, ceiling, floor int, set func(int)) (Change, bool) {
	label := func(v int) string {
		if v == 0 {
			return "0 (unlimited)"
		}
		return itoa(v)
	}
	switch {
	case value == 0 && ceiling > 0:
		set(ceiling)
		return Change{Key: key, From: label(0), To: label(ceiling), Why: "capped by the tier"}, true
	case ceiling > 0 && value > ceiling:
		set(ceiling)
		return Change{Key: key, From: label(value), To: label(ceiling), Why: "capped by the tier"}, true
	case floor > 0 && value > 0 && value < floor:
		set(floor)
		return Change{Key: key, From: label(value), To: label(floor), Why: "raised to the tier floor"}, true
	default:
		return Change{}, false
	}
}

// Preview returns the changes mode would make to a copy of cfg, leaving cfg
// untouched. It is what the CLI shows an operator before a run.
func Preview(m Mode, cfg *config.Config) ([]Change, error) {
	if cfg == nil {
		return nil, fmt.Errorf("scanmode: nil config")
	}
	clone := *cfg
	return Resolve(m, &clone)
}

func itoa(n int) string { return fmt.Sprintf("%d", n) }
