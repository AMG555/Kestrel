// Package mailbox models messages exchanged between agents that share a run.
//
// A supervisor tree is only debuggable if a sub-agent can say something to
// another one and be sure it was heard. The mailbox is that channel: a message
// names its sender and recipient, carries a closed-kind intent and a body, and
// moves through a small lifecycle (pending → delivered → acked) so a recipient
// can tell whether it has already consumed a message. Messages are scoped to a
// conversation, so every agent in one run shares one mailbox and no message
// leaks into another run.
//
// The package is pure: it defines the message, its closed vocabularies and its
// validation, but no storage or blocking. The datastore layer persists the
// message; the wait (long-poll) is a caller concern.
package mailbox

import (
	"fmt"
	"strings"
	"time"
)

// Bounds keep one message a coordination note rather than a data channel.
const (
	// MaxBodyRunes bounds a message body.
	MaxBodyRunes = 8000
	// MaxSubjectRunes bounds a subject.
	MaxSubjectRunes = 200
	// MaxAgentNameRunes bounds a sender or recipient name.
	MaxAgentNameRunes = 64
)

// Kind is the closed vocabulary of a message's intent.
type Kind string

const (
	// KindRequest asks the recipient to do something.
	KindRequest Kind = "request"
	// KindReply answers a request.
	KindReply Kind = "reply"
	// KindNote is an informational remark with no action expected.
	KindNote Kind = "note"
	// KindAlert flags something the recipient should look at now.
	KindAlert Kind = "alert"
)

// Status is the closed lifecycle of a message.
type Status string

const (
	// StatusPending means the recipient has not read the message.
	StatusPending Status = "pending"
	// StatusDelivered means the recipient has read the message.
	StatusDelivered Status = "delivered"
	// StatusAcked means the recipient has acknowledged it.
	StatusAcked Status = "acked"
)

// Message is one mailbox entry.
type Message struct {
	ID             string    `json:"id"`
	ConversationID string    `json:"conversation_id,omitempty"`
	ProjectID      string    `json:"project_id,omitempty"`
	FromAgent      string    `json:"from_agent"`
	ToAgent        string    `json:"to_agent"`
	Kind           Kind      `json:"kind"`
	Subject        string    `json:"subject,omitempty"`
	Body           string    `json:"body"`
	ReplyTo        string    `json:"reply_to,omitempty"`
	Status         Status    `json:"status"`
	CreatedAt      time.Time `json:"created_at"`
	DeliveredAt    time.Time `json:"delivered_at,omitempty"`
}

// ValidKind reports whether k is a known kind.
func ValidKind(k Kind) bool {
	switch k {
	case KindRequest, KindReply, KindNote, KindAlert:
		return true
	default:
		return false
	}
}

// ValidStatus reports whether s is a known status.
func ValidStatus(s Status) bool {
	switch s {
	case StatusPending, StatusDelivered, StatusAcked:
		return true
	default:
		return false
	}
}

// Normalize canonicalizes a message in place — trims free text, defaults the
// kind to `note` and the status to `pending` — and then validates it.
func (m *Message) Normalize() error {
	if m == nil {
		return fmt.Errorf("message is nil")
	}
	m.ConversationID = strings.TrimSpace(m.ConversationID)
	m.ProjectID = strings.TrimSpace(m.ProjectID)
	m.FromAgent = strings.TrimSpace(m.FromAgent)
	m.ToAgent = strings.TrimSpace(m.ToAgent)
	m.Subject = strings.TrimSpace(m.Subject)
	m.Body = strings.TrimSpace(m.Body)
	m.ReplyTo = strings.TrimSpace(m.ReplyTo)
	if m.Kind == "" {
		m.Kind = KindNote
	}
	m.Kind = Kind(strings.ToLower(string(m.Kind)))
	if m.Status == "" {
		m.Status = StatusPending
	}
	m.Status = Status(strings.ToLower(string(m.Status)))
	return Validate(m)
}

// Validate checks a message without mutating it.
func Validate(m *Message) error {
	if m == nil {
		return fmt.Errorf("message is nil")
	}
	if m.FromAgent == "" {
		return fmt.Errorf("message requires a sender")
	}
	if m.ToAgent == "" {
		return fmt.Errorf("message requires a recipient")
	}
	if m.FromAgent == m.ToAgent {
		return fmt.Errorf("a message cannot be sent to its own sender %q", m.FromAgent)
	}
	if len([]rune(m.FromAgent)) > MaxAgentNameRunes {
		return fmt.Errorf("sender name is too long (max %d characters)", MaxAgentNameRunes)
	}
	if len([]rune(m.ToAgent)) > MaxAgentNameRunes {
		return fmt.Errorf("recipient name is too long (max %d characters)", MaxAgentNameRunes)
	}
	if m.Body == "" {
		return fmt.Errorf("message requires a body")
	}
	if len([]rune(m.Body)) > MaxBodyRunes {
		return fmt.Errorf("message body is too long (max %d characters)", MaxBodyRunes)
	}
	if len([]rune(m.Subject)) > MaxSubjectRunes {
		return fmt.Errorf("message subject is too long (max %d characters)", MaxSubjectRunes)
	}
	if !ValidKind(m.Kind) {
		return fmt.Errorf("invalid message kind %q (want request, reply, note or alert)", m.Kind)
	}
	if !ValidStatus(m.Status) {
		return fmt.Errorf("invalid message status %q (want pending, delivered or acked)", m.Status)
	}
	return nil
}
