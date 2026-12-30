package app

import (
	"context"
	"fmt"
	"strings"

	"kestrel/internal/database"
	"kestrel/internal/livebrowser"
)

// browserScopeResolver binds a browser session started for a conversation to
// that conversation's project scope. It mirrors the test-coverage tool lookup:
// the conversation must exist, be bound to a project, and the project must
// carry a usable scope_json allowlist. Any missing or malformed link fails
// closed so the browser never starts unconstrained for a bound conversation.
func browserScopeResolver(db *database.DB) livebrowser.ScopeResolver {
	return func(ctx context.Context, conversationID string) (*livebrowser.Scope, error) {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("%w: %v", livebrowser.ErrScopeUnavailable, err)
		}
		if db == nil {
			return nil, fmt.Errorf("%w: database is unavailable", livebrowser.ErrScopeUnavailable)
		}
		conversationID = strings.TrimSpace(conversationID)
		if conversationID == "" {
			return nil, fmt.Errorf("%w: conversation_id is required to resolve project scope", livebrowser.ErrScopeUnavailable)
		}
		projectID, err := db.GetConversationProjectID(conversationID)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", livebrowser.ErrScopeUnavailable, err)
		}
		projectID = strings.TrimSpace(projectID)
		if projectID == "" {
			return nil, fmt.Errorf("%w: conversation %s is not bound to a project; select a project in the conversation first", livebrowser.ErrScopeUnavailable, conversationID)
		}
		project, err := db.GetProject(projectID)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", livebrowser.ErrScopeUnavailable, err)
		}
		if project == nil {
			return nil, fmt.Errorf("%w: project %s not found", livebrowser.ErrScopeUnavailable, projectID)
		}
		scope, err := livebrowser.ParseScope(project.ScopeJSON)
		if err != nil {
			return nil, fmt.Errorf("%w: project %s: %w", livebrowser.ErrScopeUnavailable, projectID, err)
		}
		return scope, nil
	}
}
