package livebrowser

import (
	"context"
	"strings"
	"testing"
)

func TestShouldCloseNewPageTarget(t *testing.T) {
	initial := "page-1"
	page := func(id, opener string) cdpTargetInfo {
		return cdpTargetInfo{TargetID: id, Type: "page", OpenerID: opener}
	}
	cases := []struct {
		name      string
		own       bool
		info      cdpTargetInfo
		wantClose bool
	}{
		{name: "own browser closes any new page", own: true, info: page("popup-1", ""), wantClose: true},
		{name: "own browser never closes initial page", own: true, info: page(initial, ""), wantClose: false},
		{name: "own browser ignores non-page target type", own: true, info: cdpTargetInfo{TargetID: "worker-1", Type: "worker"}, wantClose: false},
		{name: "own browser ignores target without id", own: true, info: page("", ""), wantClose: false},
		{name: "remote closes opener popup", own: false, info: page("popup-1", initial), wantClose: true},
		{name: "remote resumes unrelated page", own: false, info: page("other-1", "other-page"), wantClose: false},
		{name: "remote ignores page without opener", own: false, info: page("other-1", ""), wantClose: false},
		{name: "remote never closes initial page", own: false, info: page(initial, ""), wantClose: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := shouldCloseNewPageTarget(tc.own, initial, tc.info); got != tc.wantClose {
				t.Fatalf("shouldCloseNewPageTarget(%v, %q, %+v) = %v, want %v", tc.own, initial, tc.info, got, tc.wantClose)
			}
		})
	}
}

func TestSession_TargetGuardClosesOpenedPages(t *testing.T) {
	m, fake := newFakeManager(t, Options{})
	ctx := context.Background()
	if _, err := m.Create(ctx, ""); err != nil {
		t.Fatalf("create: %v", err)
	}
	if !fake.sawBrowserCall("Target.setAutoAttach") {
		t.Fatal("session did not install the browser-level new-page target guard")
	}

	// A page opened by the session page (window.open / target=_blank) is still
	// paused waiting for the debugger and must be closed before it can load.
	fake.emitBrowser("Target.attachedToTarget", map[string]interface{}{
		"sessionId":          "popup-session",
		"waitingForDebugger": true,
		"targetInfo": map[string]interface{}{
			"targetId": "popup-1", "type": "page", "url": "", "openerId": "page-1",
		},
	})
	fake.waitClosedTarget(t, "popup-1")

	// On a shared remote browser, a new page from another tab is not ours: it
	// must be resumed rather than closed.
	fake.emitBrowser("Target.attachedToTarget", map[string]interface{}{
		"sessionId":          "other-session",
		"waitingForDebugger": true,
		"targetInfo": map[string]interface{}{
			"targetId": "other-1", "type": "page", "url": "", "openerId": "another-page",
		},
	})
	fake.waitResumedSession(t, "other-session")
	if fake.targetClosed("other-1") {
		t.Fatal("unrelated page target on a shared browser was closed")
	}

	// If the initial page itself is attached paused, resume it instead of
	// closing the session page.
	fake.emitBrowser("Target.attachedToTarget", map[string]interface{}{
		"sessionId":          "page-1-session",
		"waitingForDebugger": true,
		"targetInfo": map[string]interface{}{
			"targetId": "page-1", "type": "page", "url": "about:blank",
		},
	})
	fake.waitResumedSession(t, "page-1-session")
	if fake.targetClosed("page-1") {
		t.Fatal("initial session page was closed by its own target guard")
	}
}

func TestStartTargetGuard_OwnBrowserClosesAnyNewPage(t *testing.T) {
	fake := newFakeCDP(t)
	defer fake.Close()
	browserWS := "ws://" + strings.TrimPrefix(fake.server.URL, "http://") + "/devtools/browser/1"
	guard, err := startTargetGuard(context.Background(), browserWS, "page-1", true)
	if err != nil {
		t.Fatalf("startTargetGuard: %v", err)
	}
	defer func() { _ = guard.Close() }()

	fake.emitBrowser("Target.attachedToTarget", map[string]interface{}{
		"sessionId":          "popup-session",
		"waitingForDebugger": true,
		"targetInfo": map[string]interface{}{
			"targetId": "popup-1", "type": "page", "url": "https://evil.example/",
		},
	})
	fake.waitClosedTarget(t, "popup-1")

	fake.emitBrowser("Target.attachedToTarget", map[string]interface{}{
		"sessionId":          "other-session",
		"waitingForDebugger": true,
		"targetInfo": map[string]interface{}{
			"targetId": "other-1", "type": "page", "url": "", "openerId": "another-page",
		},
	})
	fake.waitClosedTarget(t, "other-1")
}

func TestAttachBrowser_FailsClosedWhenTargetGuardUnavailable(t *testing.T) {
	fake := newFakeCDP(t)
	defer fake.Close()
	fake.mu.Lock()
	fake.failAutoAttach = true
	fake.mu.Unlock()
	if _, err := attachBrowser(context.Background(), fake.server.URL); err == nil {
		t.Fatal("attachBrowser succeeded without a browser-level new-page guard")
	}
}

func TestAttachBrowser_AcceptsDirectPageWebSocket(t *testing.T) {
	fake := newFakeCDP(t)
	defer fake.Close()
	wsURL := "ws://" + strings.TrimPrefix(fake.server.URL, "http://") + "/devtools/page/1"
	launched, err := attachBrowser(context.Background(), wsURL)
	if err != nil {
		t.Fatalf("attachBrowser(page ws): %v", err)
	}
	launched.cleanup()
	_ = launched.cdp.Close()
}
