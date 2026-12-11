package app

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"kestrel/internal/database"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"

	"go.uber.org/zap"
)

func newAgentMessageToolEnv(t *testing.T) (*mcp.Server, context.Context, *database.DB) {
	t.Helper()
	db, err := database.NewDB(filepath.Join(t.TempDir(), "agentmsg-tool.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })

	proj, err := db.CreateProject(&database.Project{Name: "Mailbox"})
	if err != nil {
		t.Fatal(err)
	}
	conv, err := db.CreateConversation("mailbox", database.ConversationCreateMeta{ProjectID: proj.ID})
	if err != nil {
		t.Fatal(err)
	}
	server := mcp.NewServer(zap.NewNop())
	registerAgentMessageTools(server, db, zap.NewNop())
	ctx := mcp.WithMCPConversationID(context.Background(), conv.ID)
	return server, ctx, db
}

func TestAgentMessageToolsSendCheckAck(t *testing.T) {
	server, ctx, _ := newAgentMessageToolEnv(t)

	result, _, err := server.CallTool(ctx, builtin.ToolSendAgentMessage, map[string]interface{}{
		"from_agent": "Coordinator",
		"to_agent":   "recon",
		"body":       "check /admin",
		"kind":       "request",
		"subject":    "found a panel",
	})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("send result=%#v err=%v", result, err)
	}
	if text := toolResultText(result); !strings.Contains(text, "Coordinator") || !strings.Contains(text, "recon") {
		t.Fatalf("unexpected send output: %s", text)
	}

	// The recipient's first check claims the pending message.
	result, _, err = server.CallTool(ctx, builtin.ToolCheckAgentMessages, map[string]interface{}{
		"agent":   "recon",
		"wait_ms": 1000,
	})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("check result=%#v err=%v", result, err)
	}
	text := toolResultText(result)
	for _, want := range []string{"check /admin", "from=Coordinator", "kind=request"} {
		if !strings.Contains(text, want) {
			t.Fatalf("check output missing %q: %s", want, text)
		}
	}
	// Pull the id out of the rendered line to ack it.
	id := extractMessageID(text)
	if id == "" {
		t.Fatalf("could not find a message id in: %s", text)
	}

	// A second check has nothing pending: the message was delivered.
	result, _, err = server.CallTool(ctx, builtin.ToolCheckAgentMessages, map[string]interface{}{"agent": "recon", "wait_ms": 0})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("second check result=%#v err=%v", result, err)
	}
	if text := toolResultText(result); !strings.Contains(text, "No messages") {
		t.Fatalf("delivered message re-appeared: %s", text)
	}

	// include_delivered shows it again without changing status.
	result, _, err = server.CallTool(ctx, builtin.ToolCheckAgentMessages, map[string]interface{}{"agent": "recon", "include_delivered": true})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("include-delivered check result=%#v err=%v", result, err)
	}
	if text := toolResultText(result); !strings.Contains(text, "status=delivered") {
		t.Fatalf("include-delivered did not show the message: %s", text)
	}

	result, _, err = server.CallTool(ctx, builtin.ToolAckAgentMessage, map[string]interface{}{"message_id": id})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("ack result=%#v err=%v", result, err)
	}
	if text := toolResultText(result); !strings.Contains(text, "acknowledged") {
		t.Fatalf("unexpected ack output: %s", text)
	}
}

func TestAgentMessageToolsWaitReturnsWhenEmpty(t *testing.T) {
	server, ctx, _ := newAgentMessageToolEnv(t)
	result, _, err := server.CallTool(ctx, builtin.ToolCheckAgentMessages, map[string]interface{}{
		"agent":   "nobody",
		"wait_ms": 150,
	})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("wait result=%#v err=%v", result, err)
	}
	if text := toolResultText(result); !strings.Contains(text, "No messages") {
		t.Fatalf("empty wait output: %s", text)
	}
}

func TestAgentMessageToolsRequireConversationAndArgs(t *testing.T) {
	server, _, _ := newAgentMessageToolEnv(t)

	// Without a conversation there is no run to scope the message to.
	result, _, err := server.CallTool(context.Background(), builtin.ToolSendAgentMessage, map[string]interface{}{
		"from_agent": "a", "to_agent": "b", "body": "x",
	})
	if err != nil || result == nil || !result.IsError {
		t.Fatalf("unscoped send was accepted: result=%#v err=%v", result, err)
	}

	server2, ctx, _ := newAgentMessageToolEnv(t)

	// Self-send is refused by the message validation.
	result, _, err = server2.CallTool(ctx, builtin.ToolSendAgentMessage, map[string]interface{}{
		"from_agent": "a", "to_agent": "a", "body": "x",
	})
	if err != nil || result == nil || !result.IsError {
		t.Fatalf("self-send was accepted: result=%#v err=%v", result, err)
	}

	// The inbox name is required.
	result, _, err = server2.CallTool(ctx, builtin.ToolCheckAgentMessages, map[string]interface{}{})
	if err != nil || result == nil || !result.IsError {
		t.Fatalf("check without an agent was accepted: result=%#v err=%v", result, err)
	}
}

// extractMessageID pulls the first `id=<value>` token out of a rendered inbox.
func extractMessageID(text string) string {
	const marker = "id="
	i := strings.Index(text, marker)
	if i < 0 {
		return ""
	}
	rest := text[i+len(marker):]
	if j := strings.IndexAny(rest, " \n"); j >= 0 {
		return rest[:j]
	}
	return rest
}
