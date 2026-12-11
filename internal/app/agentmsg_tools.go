package app

import (
	"context"
	"fmt"
	"strings"
	"time"

	"kestrel/internal/database"
	"kestrel/internal/mailbox"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"

	"go.uber.org/zap"
)

const (
	// agentMessageWaitTick is how often the wait loop re-checks the mailbox.
	agentMessageWaitTick = 250 * time.Millisecond
	// agentMessageMaxWaitMS bounds a single wait so a tool call cannot hang.
	agentMessageMaxWaitMS = 60000
)

// registerAgentMessageTools registers the agent-to-agent mailbox. A supervisor
// tree is only debuggable if one agent can tell another something and know it
// was heard: these tools let an agent send a message to a peer by name, read its
// own inbox (optionally waiting a bounded time for one to arrive), and
// acknowledge a message. Messages are scoped to the conversation, so every agent
// in a run shares one mailbox and nothing leaks into another run.
func registerAgentMessageTools(mcpServer *mcp.Server, db *database.DB, logger *zap.Logger) {
	if mcpServer == nil || db == nil {
		return
	}

	sendTool := mcp.Tool{
		Name: builtin.ToolSendAgentMessage,
		Description: "Send a message to another agent in the current run by name (for example a coordinator, a recon sub-agent or the reporter). " +
			"Use it to hand off a finding, ask a peer to do something, or flag a problem; the recipient reads it with check_agent_messages. " +
			"Kind is request | reply | note | alert; set reply_to to the id of the message you are answering. Returns the message id.",
		ShortDescription: "Send a message to another agent in this run",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"from_agent": map[string]interface{}{"type": "string", "description": "Your own agent name."},
				"to_agent":   map[string]interface{}{"type": "string", "description": "The recipient's agent name."},
				"body":       map[string]interface{}{"type": "string", "description": "The message: what you want the recipient to know or do."},
				"kind":       map[string]interface{}{"type": "string", "enum": []string{"request", "reply", "note", "alert"}},
				"subject":    map[string]interface{}{"type": "string", "description": "Short one-line subject."},
				"reply_to":   map[string]interface{}{"type": "string", "description": "Id of the message this answers, if any."},
			},
			"required": []string{"from_agent", "to_agent", "body"},
		},
	}
	mcpServer.RegisterTool(sendTool, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		convID := conversationIDFromToolCtx(ctx)
		if convID == "" {
			return textResult("error: no active conversation; agent messages are scoped to a run", true), nil
		}
		msg := &mailbox.Message{
			ConversationID: convID,
			FromAgent:      strArg(args, "from_agent"),
			ToAgent:        strArg(args, "to_agent"),
			Kind:           mailbox.Kind(strArg(args, "kind")),
			Subject:        strArg(args, "subject"),
			Body:           strArg(args, "body"),
			ReplyTo:        strArg(args, "reply_to"),
		}
		if pid, err := db.GetConversationProjectID(convID); err == nil {
			msg.ProjectID = strings.TrimSpace(pid)
		}
		saved, err := db.SendAgentMessage(msg)
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		if logger != nil {
			logger.Info("agent message sent",
				zap.String("conversation_id", convID),
				zap.String("from", saved.FromAgent),
				zap.String("to", saved.ToAgent),
				zap.String("kind", string(saved.Kind)),
			)
		}
		return textResult(fmt.Sprintf("message %s sent from %s to %s (%s).", saved.ID, saved.FromAgent, saved.ToAgent, saved.Kind), false), nil
	})

	checkTool := mcp.Tool{
		Name:             builtin.ToolCheckAgentMessages,
		Description:      "Read your own inbox in the current run (messages addressed to `agent`). By default pending messages are returned and marked delivered so a second check does not re-show them; set wait_ms to block up to that many milliseconds for one to arrive (0 checks once and returns immediately), and include_delivered=true to also see already-read messages without changing their status.",
		ShortDescription: "Read (or wait a bounded time for) messages addressed to an agent",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"agent":             map[string]interface{}{"type": "string", "description": "Your own agent name (the inbox to read)."},
				"wait_ms":           map[string]interface{}{"type": "integer", "description": "Block up to this many milliseconds for a message (0-60000; default 0)."},
				"limit":             map[string]interface{}{"type": "integer", "description": "Maximum messages to return (default 50, max 200)."},
				"include_delivered": map[string]interface{}{"type": "boolean", "description": "Also list already-delivered messages, without changing their status."},
			},
			"required": []string{"agent"},
		},
	}
	mcpServer.RegisterTool(checkTool, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		convID := conversationIDFromToolCtx(ctx)
		if convID == "" {
			return textResult("error: no active conversation; agent messages are scoped to a run", true), nil
		}
		agent := strArg(args, "agent")
		if agent == "" {
			return textResult("error: agent is required (the inbox to read)", true), nil
		}
		limit := intArg(args, "limit", 0)

		if boolArg(args, "include_delivered") {
			msgs, err := db.ListAgentMessages(convID, agent, true, limit)
			if err != nil {
				return textResult("error: "+err.Error(), true), nil
			}
			return textResult(renderAgentMessages(agent, msgs, false), false), nil
		}

		wait := intArg(args, "wait_ms", 0)
		if wait < 0 {
			wait = 0
		}
		if wait > agentMessageMaxWaitMS {
			wait = agentMessageMaxWaitMS
		}
		deadline := time.Now().Add(time.Duration(wait) * time.Millisecond)
		for {
			msgs, err := db.ClaimAgentMessages(convID, agent, limit)
			if err != nil {
				return textResult("error: "+err.Error(), true), nil
			}
			if len(msgs) > 0 {
				return textResult(renderAgentMessages(agent, msgs, true), false), nil
			}
			if !time.Now().Before(deadline) {
				return textResult(fmt.Sprintf("No messages for agent %q.", agent), false), nil
			}
			select {
			case <-ctx.Done():
				return textResult(fmt.Sprintf("No messages for agent %q before the wait was interrupted.", agent), false), nil
			case <-time.After(agentMessageWaitTick):
			}
		}
	})

	ackTool := mcp.Tool{
		Name:             builtin.ToolAckAgentMessage,
		Description:      "Acknowledge a message you have read, so its sender can tell it was consumed. Reports whether the message was newly acknowledged.",
		ShortDescription: "Acknowledge a mailbox message",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"message_id": map[string]interface{}{"type": "string", "description": "Id of the message to acknowledge."},
			},
			"required": []string{"message_id"},
		},
	}
	mcpServer.RegisterTool(ackTool, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		id := strArg(args, "message_id")
		if id == "" {
			return textResult("error: message_id is required", true), nil
		}
		acked, err := db.AckAgentMessage(id)
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		if !acked {
			return textResult(fmt.Sprintf("Message %s was already acknowledged or does not exist.", id), false), nil
		}
		return textResult(fmt.Sprintf("Message %s acknowledged.", id), false), nil
	})
}

// renderAgentMessages formats an inbox for the model. claimed marks messages
// that were just moved to delivered.
func renderAgentMessages(agent string, msgs []*mailbox.Message, claimed bool) string {
	if len(msgs) == 0 {
		return fmt.Sprintf("No messages for agent %q.", agent)
	}
	var b strings.Builder
	verb := "message(s)"
	if claimed {
		verb = "new message(s)"
	}
	fmt.Fprintf(&b, "%d %s for agent %q:\n", len(msgs), verb, agent)
	for _, m := range msgs {
		subject := ""
		if m.Subject != "" {
			subject = " — " + m.Subject
		}
		fmt.Fprintf(&b, "  - id=%s from=%s kind=%s status=%s%s\n", m.ID, m.FromAgent, m.Kind, m.Status, subject)
		fmt.Fprintf(&b, "      %s\n", truncateRunes(m.Body, 500))
		if m.ReplyTo != "" {
			fmt.Fprintf(&b, "      (reply to %s)\n", m.ReplyTo)
		}
	}
	return strings.TrimRight(b.String(), "\n")
}
