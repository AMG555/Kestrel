package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"kestrel/internal/agent"
	"kestrel/internal/authctx"
	"kestrel/internal/database"
	"kestrel/internal/mcp"
)

// resolveMCPConversationContext validates the optional explicit
// conversation-context header and returns a request context with the MCP and
// agent conversation contexts bound when the header is present. An absent
// header leaves the context unchanged; a supplied but malformed, nonexistent or
// unauthorized conversation returns a fail-closed status and message before any
// tool dispatch.
func resolveMCPConversationContext(r *http.Request, db *database.DB) (ctx context.Context, status int, message string) {
	if r == nil {
		return nil, http.StatusBadRequest, "invalid request"
	}
	values := r.Header.Values(mcp.ConversationIDHeader)
	if len(values) == 0 {
		return r.Context(), 0, ""
	}
	if len(values) != 1 {
		return nil, http.StatusForbidden, fmt.Sprintf("%s must be supplied exactly once with a single conversation id", mcp.ConversationIDHeader)
	}
	conversationID := strings.TrimSpace(values[0])
	if conversationID == "" {
		return nil, http.StatusForbidden, fmt.Sprintf("%s is empty; supply a conversation id visible to your RBAC scope or omit the header for tools that do not require a conversation", mcp.ConversationIDHeader)
	}
	principal, ok := authctx.PrincipalFromContext(r.Context())
	if !ok {
		return nil, http.StatusForbidden, "missing authenticated principal for conversation context verification"
	}
	if db == nil {
		return nil, http.StatusServiceUnavailable, fmt.Sprintf("cannot verify %s: database is unavailable", mcp.ConversationIDHeader)
	}
	exists, err := db.ConversationExists(conversationID)
	if err != nil {
		return nil, http.StatusServiceUnavailable, fmt.Sprintf("cannot verify %s: %v", mcp.ConversationIDHeader, err)
	}
	if !exists {
		return nil, http.StatusForbidden, fmt.Sprintf("invalid %s: conversation %s does not exist", mcp.ConversationIDHeader, conversationID)
	}
	if !db.UserCanAccessResource(principal.UserID, principal.ScopeFor("mcp:execute"), "conversation", conversationID) {
		return nil, http.StatusForbidden, fmt.Sprintf("conversation %s is outside your RBAC scope; %s must name a conversation you can access", conversationID, mcp.ConversationIDHeader)
	}
	ctx = r.Context()
	ctx = agent.WithAgentConversationID(ctx, conversationID)
	ctx = mcp.WithMCPConversationID(ctx, conversationID)
	if projectID, err := db.GetConversationProjectID(conversationID); err == nil {
		if projectID = strings.TrimSpace(projectID); projectID != "" {
			ctx = mcp.WithMCPProjectID(ctx, projectID)
		}
	}
	return ctx, 0, ""
}

// prepareMCPHTTPRequest validates the optional explicit conversation-context
// header on raw HTTP MCP requests and binds both the MCP and agent conversation
// contexts when it is present. Missing context is left for individual
// conversation-bound tools to refuse with an actionable error; a supplied but
// invalid or unauthorized conversation is rejected fail-closed before any
// JSON-RPC method (including tools/list) runs.
func prepareMCPHTTPRequest(w http.ResponseWriter, r *http.Request, db *database.DB) (*http.Request, bool) {
	if r == nil {
		writeMCPHTTPError(w, http.StatusBadRequest, "invalid request")
		return nil, false
	}
	if len(r.Header.Values(mcp.ConversationIDHeader)) == 0 {
		return r, true
	}
	ctx, status, message := resolveMCPConversationContext(r, db)
	if status != 0 {
		writeMCPHTTPError(w, status, message)
		return nil, false
	}
	return r.WithContext(ctx), true
}

func writeMCPHTTPError(w http.ResponseWriter, status int, message string) {
	if w == nil {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"error":  message,
		"header": mcp.ConversationIDHeader,
	})
}
