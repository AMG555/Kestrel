package webhook

import (
	"fmt"
	"strings"
	"time"
)

// EventType is the closed vocabulary of events an outbound webhook carries. An
// unknown type is refused, so the set Kestrel can deliver and the set a receiver
// or an event filter may subscribe to cannot drift apart.
type EventType string

const (
	// EventVulnerabilityDetected is a finding recorded at or above the channel's
	// minimum severity.
	EventVulnerabilityDetected EventType = "vulnerability.detected"
	// EventRunCompleted is an agent run that reached a clean terminal state.
	EventRunCompleted EventType = "run.completed"
	// EventRunFailed is an agent run that ended with an error.
	EventRunFailed EventType = "run.failed"
)

var eventTypes = []EventType{EventVulnerabilityDetected, EventRunCompleted, EventRunFailed}

// EventTypes returns the closed event vocabulary as strings, in a stable order.
func EventTypes() []string {
	out := make([]string, 0, len(eventTypes))
	for _, t := range eventTypes {
		out = append(out, string(t))
	}
	return out
}

// NormalizeEventType validates a type against the closed vocabulary, trimming
// and lower-casing first. An unknown type is an error naming the accepted set.
func NormalizeEventType(s string) (EventType, error) {
	v := EventType(strings.ToLower(strings.TrimSpace(s)))
	for _, t := range eventTypes {
		if v == t {
			return t, nil
		}
	}
	return "", fmt.Errorf("unknown webhook event %q (want one of: %s)", strings.TrimSpace(s), strings.Join(EventTypes(), ", "))
}

// ParseEventFilter turns a configured list of event types into a subscription
// set. An empty list means "every event" (a nil set, matched by Wants); an
// unknown type is an error rather than a silently dropped subscription, so a
// typo cannot mute a channel without a word.
func ParseEventFilter(list []string) (map[EventType]bool, error) {
	if len(list) == 0 {
		return nil, nil
	}
	out := make(map[EventType]bool, len(list))
	for _, raw := range list {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		t, err := NormalizeEventType(raw)
		if err != nil {
			return nil, err
		}
		out[t] = true
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

// Event is one outbound webhook delivery. Exactly one of the payload blocks is
// set, matching the event type, so a receiver can switch on `event` and trust
// that the block it reads is the one that belongs to it.
type Event struct {
	Event         EventType             `json:"event"`
	Timestamp     string                `json:"timestamp"`
	Vulnerability *VulnerabilitySummary `json:"vulnerability,omitempty"`
	Run           *RunSummary           `json:"run,omitempty"`
}

// NewRunEvent builds a run.completed or run.failed event for a finished run.
func NewRunEvent(status, conversationID, projectID, errText string, durationMs int64, at time.Time) Event {
	event := EventRunCompleted
	if status == "failed" {
		event = EventRunFailed
	}
	if at.IsZero() {
		at = time.Now()
	}
	return Event{
		Event:     event,
		Timestamp: at.UTC().Format(time.RFC3339),
		Run: &RunSummary{
			ConversationID: strings.TrimSpace(conversationID),
			ProjectID:      strings.TrimSpace(projectID),
			Status:         strings.TrimSpace(status),
			Error:          strings.TrimSpace(errText),
			DurationMs:     durationMs,
		},
	}
}

// RunSummary describes a finished agent run: which conversation and project it
// belonged to, how it ended, and how long it ran. It carries no finding text, so
// a run event can never leak engagement detail into a chat channel.
type RunSummary struct {
	ConversationID string `json:"conversation_id,omitempty"`
	ProjectID      string `json:"project_id,omitempty"`
	Status         string `json:"status"`
	Error          string `json:"error,omitempty"`
	DurationMs     int64  `json:"duration_ms,omitempty"`
}

// VulnerabilitySummary summarizes a finding for alerting. It intentionally
// carries the finding's shape and never its raw evidence or PoC, so an alert
// channel is not turned into a distribution point for a payload.
type VulnerabilitySummary struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Severity    string `json:"severity"`
	Type        string `json:"type"`
	Target      string `json:"target"`
	Impact      string `json:"impact"`
	Remediation string `json:"remediation,omitempty"`
}

var severityRank = map[string]int{
	"info":     0,
	"low":      1,
	"medium":   2,
	"high":     3,
	"critical": 4,
}

// ShouldAlert reports whether a finding at findingSeverity meets the channel's
// minimum severity. An unrecognized finding severity ranks at the bottom (so it
// is only delivered by a channel that asks for everything), and an unrecognized
// or empty minimum defaults to high, so a misconfigured threshold never turns
// into "deliver everything".
func ShouldAlert(findingSeverity, minSeverity string) bool {
	fRank, ok := severityRank[strings.ToLower(strings.TrimSpace(findingSeverity))]
	if !ok {
		fRank = 0
	}
	mRank, ok := severityRank[strings.ToLower(strings.TrimSpace(minSeverity))]
	if !ok {
		mRank = 3
	}
	return fRank >= mRank
}
