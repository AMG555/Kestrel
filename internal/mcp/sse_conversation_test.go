package mcp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.uber.org/zap"
)

func TestSSESessionCarriesConversationContextAndRejectsMismatch(t *testing.T) {
	server := NewServer(zap.NewNop())
	server.RegisterTool(Tool{Name: "probe", InputSchema: map[string]interface{}{"type": "object"}}, func(ctx context.Context, args map[string]interface{}) (*ToolResult, error) {
		return &ToolResult{Content: []Content{{Type: "text", Text: "conv=" + MCPConversationIDFromContext(ctx)}}}, nil
	})
	client := &sseClient{id: "sse-session", conversationID: "conv-from-sse", send: make(chan []byte, 4)}
	server.mu.Lock()
	server.sseClients[client.id] = client
	server.mu.Unlock()

	post := func(sessionID, headerConversation, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/mcp?sessionid="+sessionID, strings.NewReader(body))
		if headerConversation != "" {
			req = req.WithContext(WithMCPConversationID(req.Context(), headerConversation))
		}
		rec := httptest.NewRecorder()
		server.HandleHTTP(rec, req)
		return rec
	}

	// A session created with conversation context binds later POSTs that omit it.
	rec := post(client.id, "", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"probe","arguments":{}}}`)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("session POST status = %d: %s", rec.Code, rec.Body.String())
	}
	select {
	case payload := <-client.send:
		if !strings.Contains(string(payload), "conv=conv-from-sse") {
			t.Fatalf("SSE session did not bind stored conversation: %s", payload)
		}
	default:
		t.Fatal("expected SSE response payload")
	}

	// A conflicting conversation on the POST fails closed instead of overriding the session.
	rec = post(client.id, "conv-other", `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "does not match") {
		t.Fatalf("conflicting conversation status = %d: %s", rec.Code, rec.Body.String())
	}

	// A session without conversation context can accept a verified conversation on POST.
	plain := &sseClient{id: "plain-session", send: make(chan []byte, 4)}
	server.mu.Lock()
	server.sseClients[plain.id] = plain
	server.mu.Unlock()
	rec = post(plain.id, "conv-on-post", `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"probe","arguments":{}}}`)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("plain session POST status = %d: %s", rec.Code, rec.Body.String())
	}
	select {
	case payload := <-plain.send:
		if !strings.Contains(string(payload), "conv=conv-on-post") {
			t.Fatalf("POST conversation context was not used: %s", payload)
		}
	default:
		t.Fatal("expected SSE response payload")
	}
}
