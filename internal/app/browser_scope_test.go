package app

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"kestrel/internal/database"
	"kestrel/internal/livebrowser"

	"go.uber.org/zap"
)

func TestBrowserScopeResolverBindsProjectScopeAndFailsClosed(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "browser-scope.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	resolver := browserScopeResolver(db)
	ctx := context.Background()

	validProject, err := db.CreateProject(&database.Project{Name: "Valid", ScopeJSON: `{"targets":["192.0.2.10"],"exclude":["192.0.2.11"]}`})
	if err != nil {
		t.Fatal(err)
	}
	validConv, err := db.CreateConversation("valid", database.ConversationCreateMeta{ProjectID: validProject.ID})
	if err != nil {
		t.Fatal(err)
	}
	scope, err := resolver(ctx, validConv.ID)
	if err != nil {
		t.Fatalf("valid project scope: %v", err)
	}
	if scope == nil {
		t.Fatal("valid project returned nil scope")
	}
	if err := scope.CheckTarget("http://192.0.2.10/"); err != nil {
		t.Fatalf("valid target refused: %v", err)
	}
	if err := scope.CheckTarget("http://192.0.2.11/"); !errors.Is(err, livebrowser.ErrOutOfScope) {
		t.Fatalf("excluded target error = %v, want ErrOutOfScope", err)
	}

	unboundConv, err := db.CreateConversation("unbound", database.ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name      string
		convID    string
		wantTexts []string
	}{
		{name: "empty conversation", convID: "  ", wantTexts: []string{"conversation_id is required"}},
		{name: "missing conversation", convID: "does-not-exist", wantTexts: []string{"conversation not found"}},
		{name: "unbound conversation", convID: unboundConv.ID, wantTexts: []string{"not bound to a project"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scope, err := resolver(ctx, tc.convID)
			if scope != nil || !errors.Is(err, livebrowser.ErrScopeUnavailable) {
				t.Fatalf("resolver = (%v, %v), want nil and ErrScopeUnavailable", scope, err)
			}
			for _, want := range tc.wantTexts {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not contain %q", err, want)
				}
			}
		})
	}

	scopeCases := []struct {
		name      string
		scopeJSON string
	}{
		{name: "empty scope_json", scopeJSON: ""},
		{name: "malformed scope_json", scopeJSON: "{not json"},
		{name: "no targets", scopeJSON: `{"targets":[]}`},
	}
	for _, tc := range scopeCases {
		t.Run(tc.name, func(t *testing.T) {
			proj, err := db.CreateProject(&database.Project{Name: tc.name, ScopeJSON: tc.scopeJSON})
			if err != nil {
				t.Fatal(err)
			}
			conv, err := db.CreateConversation(tc.name, database.ConversationCreateMeta{ProjectID: proj.ID})
			if err != nil {
				t.Fatal(err)
			}
			scope, err := resolver(ctx, conv.ID)
			if scope != nil || !errors.Is(err, livebrowser.ErrScopeUnavailable) || !errors.Is(err, livebrowser.ErrOutOfScope) {
				t.Fatalf("resolver = (%v, %v), want nil and ErrScopeUnavailable+ErrOutOfScope", scope, err)
			}
		})
	}

	deletedProject, err := db.CreateProject(&database.Project{Name: "Deleted", ScopeJSON: `{"targets":["192.0.2.10"]}`})
	if err != nil {
		t.Fatal(err)
	}
	deletedConv, err := db.CreateConversation("deleted", database.ConversationCreateMeta{ProjectID: deletedProject.ID})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteProject(deletedProject.ID); err != nil {
		t.Fatal(err)
	}
	if scope, err := resolver(ctx, deletedConv.ID); scope != nil || !errors.Is(err, livebrowser.ErrScopeUnavailable) || !strings.Contains(err.Error(), "not bound to a project") {
		t.Fatalf("deleted project resolver = (%v, %v), want ErrScopeUnavailable unbound", scope, err)
	}

	noDB := browserScopeResolver(nil)
	if scope, err := noDB(ctx, "anything"); scope != nil || !errors.Is(err, livebrowser.ErrScopeUnavailable) {
		t.Fatalf("nil db resolver = (%v, %v), want ErrScopeUnavailable", scope, err)
	}
}
