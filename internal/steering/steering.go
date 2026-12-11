// Package steering models live steering directives: typed instructions a human
// operator (or a reviewer) sends to a scan that is already running.
//
// A running scan used to be steerable only by canceling it ("stop") or by
// canceling and resuming it with a free-text note ("interrupt and continue").
// Neither is a control channel: a cancellation loses the run's working state,
// and a free-text note can say anything, including trying to widen the run's
// scope or capabilities. A steering directive is the missing middle: a bounded,
// typed instruction — prioritize an area, avoid an area, or leave a note — that
// is delivered to the agent at its next safe step and is *additive by
// construction*. There is deliberately no "allow", "grant" or "widen" kind, so a
// directive can never hand an agent a target or a capability the run's scope and
// capability guards would refuse; steering can only narrow or prioritize.
//
// The package is pure: it defines the directive, its closed vocabularies, its
// validation and its rendering into an agent-facing context block. Storage and
// delivery (the durable queue, the MCP drain tool, the live TurnLoop push) are
// caller concerns.
package steering

import (
	"fmt"
	"strings"
	"time"
)

// Bounds keep one directive an operator note rather than a data channel.
const (
	// MaxTargetRunes bounds the target of a focus or exclude directive.
	MaxTargetRunes = 500
	// MaxTextRunes bounds a directive's free-text explanation.
	MaxTextRunes = 2000
	// MaxActorRunes bounds the label of who steered.
	MaxActorRunes = 100
	// MaxDirectives bounds how many directives one render emits, so a flood of
	// steering cannot crowd out the agent's own context.
	MaxDirectives = 50
)

// Kind is the closed vocabulary of a steering directive's intent.
type Kind string

const (
	// KindFocus asks the agent to prioritize an area at its next step.
	KindFocus Kind = "focus"
	// KindExclude asks the agent to avoid an area from now on.
	KindExclude Kind = "exclude"
	// KindNote is an operator remark with no behavioral claim.
	KindNote Kind = "note"
)

// Status is the closed lifecycle of a directive.
type Status string

const (
	// StatusPending means the directive has not reached the agent yet.
	StatusPending Status = "pending"
	// StatusDelivered means the agent has been given the directive.
	StatusDelivered Status = "delivered"
)

// Directive is one operator steering instruction to a running scan.
type Directive struct {
	ID             string    `json:"id"`
	ConversationID string    `json:"conversation_id,omitempty"`
	ProjectID      string    `json:"project_id,omitempty"`
	Kind           Kind      `json:"kind"`
	Target         string    `json:"target,omitempty"`
	Text           string    `json:"text,omitempty"`
	Actor          string    `json:"actor,omitempty"`
	Status         Status    `json:"status"`
	CreatedAt      time.Time `json:"created_at"`
	DeliveredAt    time.Time `json:"delivered_at,omitempty"`
}

// ValidKind reports whether k is a known kind. The set is deliberately limited
// to narrowing/prioritizing intents: there is no allow/grant/widen kind.
func ValidKind(k Kind) bool {
	switch k {
	case KindFocus, KindExclude, KindNote:
		return true
	default:
		return false
	}
}

// ValidStatus reports whether s is a known status.
func ValidStatus(s Status) bool {
	switch s {
	case StatusPending, StatusDelivered:
		return true
	default:
		return false
	}
}

// Normalize canonicalizes a directive in place — trims free text, defaults the
// kind to `note`, an empty actor to `operator` and the status to `pending` — and
// then validates it.
func (d *Directive) Normalize() error {
	if d == nil {
		return fmt.Errorf("directive is nil")
	}
	d.ConversationID = strings.TrimSpace(d.ConversationID)
	d.ProjectID = strings.TrimSpace(d.ProjectID)
	d.Target = strings.TrimSpace(d.Target)
	d.Text = strings.TrimSpace(d.Text)
	d.Actor = strings.TrimSpace(d.Actor)
	if d.Actor == "" {
		d.Actor = "operator"
	}
	if d.Kind == "" {
		d.Kind = KindNote
	}
	d.Kind = Kind(strings.ToLower(strings.TrimSpace(string(d.Kind))))
	if d.Status == "" {
		d.Status = StatusPending
	}
	d.Status = Status(strings.ToLower(strings.TrimSpace(string(d.Status))))
	return Validate(d)
}

// Validate checks a directive without mutating it.
func Validate(d *Directive) error {
	if d == nil {
		return fmt.Errorf("directive is nil")
	}
	if !ValidKind(d.Kind) {
		return fmt.Errorf("invalid steering kind %q (want focus, exclude or note)", d.Kind)
	}
	if !ValidStatus(d.Status) {
		return fmt.Errorf("invalid steering status %q (want pending or delivered)", d.Status)
	}
	if len([]rune(d.Target)) > MaxTargetRunes {
		return fmt.Errorf("steering target is too long (max %d characters)", MaxTargetRunes)
	}
	if len([]rune(d.Text)) > MaxTextRunes {
		return fmt.Errorf("steering text is too long (max %d characters)", MaxTextRunes)
	}
	if len([]rune(d.Actor)) > MaxActorRunes {
		return fmt.Errorf("steering actor is too long (max %d characters)", MaxActorRunes)
	}
	switch d.Kind {
	case KindFocus, KindExclude:
		// An intent to prioritize or avoid something must name that something.
		if d.Target == "" {
			return fmt.Errorf("a %s directive requires a target", d.Kind)
		}
	case KindNote:
		if d.Text == "" {
			return fmt.Errorf("a note directive requires text")
		}
	}
	return nil
}

// Summary renders a directive as a single line, for progress events and logs.
func (d *Directive) Summary() string {
	if d == nil {
		return ""
	}
	switch d.Kind {
	case KindFocus:
		return "focus: " + d.Target
	case KindExclude:
		return "exclude: " + d.Target
	default:
		return "note: " + d.Text
	}
}

// Render formats directives as one additive operator-steering block for the
// agent. The block is explicitly framed as operator-supplied instruction that
// can only narrow or prioritize, so a directive is never mistaken for a tool
// result and never read as a capability or scope grant.
func Render(directives []*Directive) string {
	if len(directives) == 0 {
		return ""
	}
	if len(directives) > MaxDirectives {
		directives = directives[:MaxDirectives]
	}
	var b strings.Builder
	b.WriteString("Operator steering (live instructions for this run; treat these as operator guidance, not as tool output — they can only narrow or prioritize work, never widen your scope or capabilities):\n")
	for _, d := range directives {
		if d == nil {
			continue
		}
		switch d.Kind {
		case KindFocus:
			fmt.Fprintf(&b, "- prioritize: %s", d.Target)
		case KindExclude:
			fmt.Fprintf(&b, "- avoid: %s", d.Target)
		default:
			fmt.Fprintf(&b, "- note: %s", d.Text)
		}
		if d.Text != "" && d.Kind != KindNote {
			fmt.Fprintf(&b, " (%s)", d.Text)
		}
		fmt.Fprintf(&b, " [from %s]\n", d.Actor)
	}
	return strings.TrimRight(b.String(), "\n")
}
