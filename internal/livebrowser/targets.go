package livebrowser

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// targetGuardCallTimeout bounds the close/resume commands issued in response to
// a browser-level target event.
const targetGuardCallTimeout = 5 * time.Second

type cdpTargetInfo struct {
	TargetID string `json:"targetId"`
	Type     string `json:"type"`
	URL      string `json:"url"`
	OpenerID string `json:"openerId"`
}

type cdpAttachedToTarget struct {
	SessionID          string        `json:"sessionId"`
	WaitingForDebugger bool          `json:"waitingForDebugger"`
	TargetInfo         cdpTargetInfo `json:"targetInfo"`
}

// startTargetGuard connects to the browser-level DevTools endpoint and enables
// page-target auto-attach with waitForDebuggerOnStart so new page targets
// (window.open / target=_blank popups) can be closed before they run or load.
// A locally launched browser closes every new page target except
// initialTargetID. Attaching to a shared remote browser closes only new page
// targets attributed to this session page's opener and resumes unrelated ones.
func startTargetGuard(ctx context.Context, browserWS, initialTargetID string, ownBrowser bool) (*cdpConn, error) {
	browserWS = strings.TrimSpace(browserWS)
	initialTargetID = strings.TrimSpace(initialTargetID)
	if browserWS == "" {
		return nil, fmt.Errorf("enable new-page target guard: browser devtools websocket is empty")
	}
	if initialTargetID == "" {
		return nil, fmt.Errorf("enable new-page target guard: initial page target id is empty")
	}
	browser, err := dialCDP(ctx, browserWS)
	if err != nil {
		return nil, fmt.Errorf("connect to browser devtools for target guard: %w", err)
	}
	browser.setEventHandler(func(method string, params json.RawMessage) {
		if method != "Target.attachedToTarget" {
			return
		}
		var ev cdpAttachedToTarget
		if err := json.Unmarshal(params, &ev); err != nil {
			return
		}
		guardAttachedTarget(browser, ev, initialTargetID, ownBrowser)
	})
	err = browser.Call(ctx, "Target.setAutoAttach", map[string]interface{}{
		"autoAttach":             true,
		"waitForDebuggerOnStart": true,
		"flatten":                true,
		"filter":                 []map[string]interface{}{{"type": "page"}},
	}, nil)
	if err != nil {
		_ = browser.Close()
		return nil, fmt.Errorf("enable new-page target guard: %w", err)
	}
	return browser, nil
}

// readPageTargetID asks the page connection which DevTools target it is, so the
// browser-level guard can distinguish the session page from newly opened ones.
func readPageTargetID(ctx context.Context, cdp *cdpConn) (string, error) {
	if cdp == nil {
		return "", fmt.Errorf("read page target info: no devtools connection")
	}
	var res struct {
		TargetInfo cdpTargetInfo `json:"targetInfo"`
	}
	if err := cdp.Call(ctx, "Target.getTargetInfo", nil, &res); err != nil {
		return "", fmt.Errorf("read page target info: %w", err)
	}
	if res.TargetInfo.Type != "" && res.TargetInfo.Type != "page" {
		return "", fmt.Errorf("read page target info: target type is %q, want page", res.TargetInfo.Type)
	}
	id := strings.TrimSpace(res.TargetInfo.TargetID)
	if id == "" {
		return "", fmt.Errorf("read page target info: target has no id")
	}
	return id, nil
}

func shouldCloseNewPageTarget(ownBrowser bool, initialTargetID string, info cdpTargetInfo) bool {
	if info.TargetID == "" || info.TargetID == initialTargetID {
		return false
	}
	if info.Type != "" && info.Type != "page" {
		return false
	}
	return ownBrowser || info.OpenerID == initialTargetID
}

func guardAttachedTarget(browser *cdpConn, ev cdpAttachedToTarget, initialTargetID string, ownBrowser bool) {
	if ev.TargetInfo.TargetID == initialTargetID {
		if ev.WaitingForDebugger && ev.SessionID != "" {
			resumeGuardedTarget(browser, ev.SessionID)
		}
		return
	}
	if shouldCloseNewPageTarget(ownBrowser, initialTargetID, ev.TargetInfo) {
		closeGuardedTarget(browser, ev.TargetInfo.TargetID)
		return
	}
	if ev.WaitingForDebugger && ev.SessionID != "" {
		resumeGuardedTarget(browser, ev.SessionID)
	}
}

func closeGuardedTarget(browser *cdpConn, targetID string) {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), targetGuardCallTimeout)
		defer cancel()
		_ = browser.Call(ctx, "Target.closeTarget", map[string]interface{}{
			"targetId": targetID,
		}, nil)
	}()
}

func resumeGuardedTarget(browser *cdpConn, sessionID string) {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), targetGuardCallTimeout)
		defer cancel()
		_ = browser.callWithSession(ctx, sessionID, "Runtime.runIfWaitingForDebugger", nil, nil)
	}()
}
