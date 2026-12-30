package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"kestrel/internal/livebrowser"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

func TestBrowserHandler_ProjectScopeBindingErrorsAndRefusals(t *testing.T) {
	gin.SetMode(gin.TestMode)
	scope, err := livebrowser.ParseScope(`{"targets":["192.0.2.10"]}`)
	if err != nil {
		t.Fatalf("ParseScope: %v", err)
	}
	fake := newBrowserFakeCDP(t)
	manager := livebrowser.NewManager(livebrowser.Options{
		Enabled:   true,
		RemoteURL: fake.server.URL,
		ScopeResolver: func(ctx context.Context, conversationID string) (*livebrowser.Scope, error) {
			if conversationID == "conv-scoped" {
				return scope, nil
			}
			return nil, errors.Join(livebrowser.ErrScopeUnavailable, errors.New("conversation not bound to a project"))
		},
	})
	t.Cleanup(manager.Close)

	h := NewBrowserHandler(manager, zap.NewNop())
	h.SetAuthCapture(true)
	h.SetAuthSessionFile(writeSavedAuthSession(t, nil))
	router := newAuthedBrowserRouter(t, h, "browser:control", "browser:read")
	router.POST("/browser/:id/navigate", h.Navigate)

	w := doJSON(t, router, http.MethodPost, "/browser", `{"conversation_id":"conv-unbound"}`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("create unbound conversation = %d, want 400: %s", w.Code, w.Body.String())
	}
	if len(manager.List()) != 0 {
		t.Fatalf("unbound create launched a session: %+v", manager.List())
	}

	w = doJSON(t, router, http.MethodPost, "/browser", `{"conversation_id":"conv-scoped"}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("create scoped conversation = %d: %s", w.Code, w.Body.String())
	}
	var created livebrowser.Status
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode create: %v", err)
	}

	w = doJSON(t, router, http.MethodPost, "/browser/"+created.ID+"/navigate", `{"url":"http://198.51.100.7/"}`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("navigate out of scope = %d, want 400: %s", w.Code, w.Body.String())
	}
	fake.mu.Lock()
	navigates := 0
	for _, call := range fake.calls {
		if call == "Page.navigate" {
			navigates++
		}
	}
	fake.mu.Unlock()
	if navigates != 0 {
		t.Fatalf("out-of-scope navigate reached Page.navigate %d times", navigates)
	}

	w = doJSON(t, router, http.MethodPost, "/browser/"+created.ID+"/navigate", `{"url":"http://192.0.2.10/app"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("navigate in scope = %d: %s", w.Code, w.Body.String())
	}

	w = doJSON(t, router, http.MethodPost, "/browser/auth-capture",
		`{"url":"http://198.51.100.7/","conversation_id":"conv-scoped"}`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("auth capture out of scope = %d, want 400: %s", w.Code, w.Body.String())
	}
	w = doJSON(t, router, http.MethodPost, "/browser/auth-capture",
		`{"url":"http://192.0.2.10/app","conversation_id":"conv-unbound"}`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("auth capture unbound conversation = %d, want 400: %s", w.Code, w.Body.String())
	}
}
