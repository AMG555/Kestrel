package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"kestrel/internal/authsession"
	"kestrel/internal/config"
	"kestrel/internal/database"
	"kestrel/internal/demoguard"
	"kestrel/internal/livebrowser"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"

	"go.uber.org/zap"
)

// registerBrowserTools exposes the live browser to the agent: it can open a page,
// read what the page says, drive it and close it. The same session is the one the
// console streams and an operator can take over, so the agent's tools share one
// page with the human instead of spawning an invisible second browser.
//
// The agent never receives pixels — it reads the extracted page text — and it
// cannot take the input lease from an operator. When an operator holds control,
// browser_act reports that clearly rather than stealing it.
func registerBrowserTools(mcpServer *mcp.Server, manager *livebrowser.Manager, logger *zap.Logger) {
	if mcpServer == nil || manager == nil {
		return
	}

	unavailable := func(err error) *mcp.ToolResult {
		return textResult("live browser is unavailable: "+err.Error()+
			" (the operator must enable browser.enabled and provide a chromium binary or browser.remote_url)", true)
	}

	mcpServer.RegisterTool(mcp.Tool{
		Name:             builtin.ToolBrowserOpen,
		ShortDescription: "Open a page in the operator-visible live browser",
		Description: "Start a live browser session the operator can watch and take over, optionally navigating to url, and return " +
			"the session id plus the page's URL, title, extracted text and interactive elements with clickable boxes. Use the id with browser_snapshot and browser_act. " +
			"Navigation is bounded; if the page stalls, the session is still returned with navigate_error and a best-effort page snapshot. " +
			"Only http/https are allowed; cloud metadata endpoints and, unless browser.allow_private is set, loopback and " +
			"private addresses are refused. When tied to a conversation, the conversation's project scope_json is enforced fail-closed " +
			"before launch and on navigation, redirects and Fetch-visible page-target HTTP(S) requests (request interception also blocks out-of-scope, " +
			"unsafe and global-egress-blocked requests); an unscoped session still enforces the URL safety and global egress checks. " +
			"A browser-level DevTools target guard pauses and closes new page targets (window.open / target=_blank) before load. " +
			"CDP Fetch is page-target preflight, not a network sandbox: WebSocket handshakes, worker/service-worker traffic, WebRTC/UDP and DNS rebinding are outside it.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"url":             map[string]interface{}{"type": "string", "description": "Page to open (http or https). Optional."},
				"conversation_id": map[string]interface{}{"type": "string", "description": "Conversation this session belongs to, so the console can attach it to the run."},
			},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		openCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
		defer cancel()
		conv := browserStringArg(args, "conversation_id")
		if conv == "" {
			conv = mcpAuthorizationConversationID(ctx)
		}
		session, err := manager.Create(openCtx, conv)
		if err != nil {
			if errors.Is(err, livebrowser.ErrUnavailable) {
				return unavailable(err), nil
			}
			logger.Error("open live browser failed", zap.Error(err))
			return textResult("error: "+err.Error(), true), nil
		}
		payload := map[string]interface{}{"session_id": session.ID, "status": session.Status()}
		if url := browserStringArg(args, "url"); url != "" {
			if _, navErr := session.Navigate(openCtx, url); navErr != nil {
				// The session exists and is worth keeping; report both facts.
				payload["navigate_error"] = navErr.Error()
			}
		}
		// Snapshot under its own bound, not the navigation context: a navigation
		// timeout must still return whatever page is readable (or a clear
		// snapshot_error) instead of failing the whole open call.
		pageCtx, pageCancel := context.WithTimeout(ctx, 5*time.Second)
		defer pageCancel()
		if page, snapErr := browserPage(pageCtx, session); snapErr == nil {
			payload["page"] = page
			if payload["navigate_error"] != nil {
				payload["page_partial"] = true
			}
		} else {
			payload["snapshot_error"] = snapErr.Error()
		}
		return jsonResult(payload, false), nil
	})

	mcpServer.RegisterTool(mcp.Tool{
		Name:             builtin.ToolBrowserSnapshot,
		ShortDescription: "Read the live browser's current page",
		Description: "Return the live browser session's current URL, title, a bounded text extraction of the page and the " +
			"interactive elements with their x, y, width and height in CSS pixels. Click an element by passing its center " +
			"to browser_act. This is what the agent reasons about; it does not receive a screenshot.",
		InputSchema: map[string]interface{}{
			"type":     "object",
			"required": []string{"session_id"},
			"properties": map[string]interface{}{
				"session_id": map[string]interface{}{"type": "string", "description": "Session id from browser_open."},
			},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		session, errResult := browserSession(manager, args)
		if errResult != nil {
			return errResult, nil
		}
		snapCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		page, err := browserPage(snapCtx, session)
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		return jsonResult(map[string]interface{}{"session_id": session.ID, "page": page}, false), nil
	})

	mcpServer.RegisterTool(mcp.Tool{
		Name:             builtin.ToolBrowserAct,
		ShortDescription: "Drive the live browser as the agent",
		Description: "Apply one input event to the live browser: click (selector or label, else x, y), move (x, y), scroll " +
			"(x, y, delta_x, delta_y), type (text) or key (key: Enter, Tab, Escape, Backspace, Delete or an arrow). Coordinates " +
			"are CSS pixels of the captured viewport. Clicking by selector or label resolves the element's position at the " +
			"moment of the click, so a reflow between snapshot and click cannot make it miss; a label matches an element's " +
			"visible text, value, placeholder or aria-label. The agent only drives the page while it holds the input lease; " +
			"if an operator has taken over, the call is refused instead of overriding them.",
		InputSchema: map[string]interface{}{
			"type":     "object",
			"required": []string{"session_id", "type"},
			"properties": map[string]interface{}{
				"session_id": map[string]interface{}{"type": "string", "description": "Session id from browser_open."},
				"type":       map[string]interface{}{"type": "string", "description": "click, move, scroll, type or key."},
				"x":          map[string]interface{}{"type": "integer", "description": "Viewport x in CSS pixels."},
				"y":          map[string]interface{}{"type": "integer", "description": "Viewport y in CSS pixels."},
				"selector":   map[string]interface{}{"type": "string", "description": "CSS selector of the element to click."},
				"label":      map[string]interface{}{"type": "string", "description": "Visible text of the element to click (inner text, value, placeholder or aria-label)."},
				"button":     map[string]interface{}{"type": "string", "description": "Mouse button for click (default left)."},
				"text":       map[string]interface{}{"type": "string", "description": "Text to insert for type."},
				"key":        map[string]interface{}{"type": "string", "description": "Named key for key."},
				"delta_x":    map[string]interface{}{"type": "integer", "description": "Horizontal scroll delta."},
				"delta_y":    map[string]interface{}{"type": "integer", "description": "Vertical scroll delta."},
			},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		session, errResult := browserSession(manager, args)
		if errResult != nil {
			return errResult, nil
		}
		ev := livebrowser.InputEvent{
			Type:     browserStringArg(args, "type"),
			X:        browserIntArg(args, "x"),
			Y:        browserIntArg(args, "y"),
			Button:   browserStringArg(args, "button"),
			Text:     browserStringArg(args, "text"),
			Key:      browserStringArg(args, "key"),
			Selector: browserStringArg(args, "selector"),
			Label:    browserStringArg(args, "label"),
			DeltaX:   browserIntArg(args, "delta_x"),
			DeltaY:   browserIntArg(args, "delta_y"),
		}
		actCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		if err := session.Act(actCtx, livebrowser.ControllerAgent, ev); err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		status := session.Status()
		out := map[string]interface{}{"ok": true, "session_id": session.ID, "controller": status.Controller, "url": status.URL}
		return jsonResult(out, false), nil
	})

	mcpServer.RegisterTool(mcp.Tool{
		Name:             builtin.ToolBrowserNetwork,
		ShortDescription: "Read captured browser request metadata",
		Description: "Read the live browser session's bounded captured network activity: requests the page itself made — documents, scripts, " +
			"stylesheets, images, XHR/fetch API calls and WebSockets — with method, redacted URL, resource type, status, MIME type, timing, " +
			"redirect and failure metadata. This is how SPA and JavaScript-driven API traffic becomes observable to the agent. " +
			"Requires browser.network_capture: true in the server config; otherwise returns enabled: false with an empty list. " +
			"No request/response headers, cookies, post data or bodies are captured, and sensitive query values are redacted. " +
			"Retention is bounded per session (oldest entries are evicted and counted in dropped); use since_sequence to poll for new entries. " +
			"Captured requests are observations, not proof that any endpoint was tested or is vulnerable.",
		InputSchema: map[string]interface{}{
			"type":     "object",
			"required": []string{"session_id"},
			"properties": map[string]interface{}{
				"session_id":     map[string]interface{}{"type": "string", "description": "Session id from browser_open."},
				"resource_type":  map[string]interface{}{"type": "string", "description": "Optional resource type filter (e.g. xhr, fetch, document, script, websocket)."},
				"method":         map[string]interface{}{"type": "string", "description": "Optional HTTP method filter (e.g. GET, POST)."},
				"state":          map[string]interface{}{"type": "string", "description": "Optional state filter: pending, completed or failed."},
				"contains":       map[string]interface{}{"type": "string", "description": "Optional case-insensitive substring match over the redacted URL."},
				"since_sequence": map[string]interface{}{"type": "integer", "description": "Only return entries with sequence greater than this value, for polling."},
				"limit":          map[string]interface{}{"type": "integer", "description": "Maximum entries to return (default 100, max 500)."},
			},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		session, errResult := browserSession(manager, args)
		if errResult != nil {
			return errResult, nil
		}
		snap := session.NetworkRequests(livebrowser.NetworkQuery{
			ResourceType:  browserStringArg(args, "resource_type"),
			Method:        browserStringArg(args, "method"),
			State:         browserStringArg(args, "state"),
			URLContains:   browserStringArg(args, "contains"),
			SinceSequence: browserInt64Arg(args, "since_sequence"),
			Limit:         browserIntArg(args, "limit"),
		})
		payload := map[string]interface{}{
			"session_id":      session.ID,
			"enabled":         snap.Enabled,
			"total":           snap.Total,
			"retained":        snap.Retained,
			"dropped":         snap.Dropped,
			"count":           snap.Count,
			"truncated":       snap.Truncated,
			"latest_sequence": snap.LatestSequence,
			"next_sequence":   snap.NextSequence,
			"entries":         snap.Entries,
		}
		if snap.Reason != "" {
			payload["reason"] = snap.Reason
		}
		return jsonResult(payload, false), nil
	})

	mcpServer.RegisterTool(mcp.Tool{
		Name:             builtin.ToolBrowserList,
		ShortDescription: "List the live browser sessions",
		Description: "Return the live browser sessions with their ids, conversations, current URL, title, controller and idle " +
			"seconds. Use it to recover a session id or to see what is already open before browser_open is refused by the " +
			"session limit.",
		InputSchema: map[string]interface{}{
			"type":       "object",
			"properties": map[string]interface{}{},
		},
	}, func(_ context.Context, _ map[string]interface{}) (*mcp.ToolResult, error) {
		sessions := manager.List()
		return jsonResult(map[string]interface{}{
			"available": manager.Available(),
			"enabled":   manager.Enabled(),
			"reason":    manager.UnavailableReason(),
			"count":     len(sessions),
			"sessions":  sessions,
		}, false), nil
	})

	mcpServer.RegisterTool(mcp.Tool{
		Name:             builtin.ToolBrowserClose,
		ShortDescription: "Close a live browser session",
		Description:      "Close a live browser session opened with browser_open. The browser process and its throwaway profile are removed.",
		InputSchema: map[string]interface{}{
			"type":     "object",
			"required": []string{"session_id"},
			"properties": map[string]interface{}{
				"session_id": map[string]interface{}{"type": "string", "description": "Session id from browser_open."},
			},
		},
	}, func(_ context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		id := browserStringArg(args, "session_id")
		if id == "" {
			return textResult("session_id is required", true), nil
		}
		if !manager.CloseSession(id) {
			return textResult("no live browser session with id "+id, true), nil
		}
		return jsonResult(map[string]interface{}{"closed": true, "session_id": id}, false), nil
	})
}

// browserSession resolves the session_id argument to a live session, returning a
// ready error result when it does not resolve.
func browserSession(manager *livebrowser.Manager, args map[string]interface{}) (*livebrowser.Session, *mcp.ToolResult) {
	id := browserStringArg(args, "session_id")
	if id == "" {
		return nil, textResult("session_id is required", true)
	}
	session, ok := manager.Get(id)
	if !ok {
		return nil, textResult("no live browser session with id "+id+"; call browser_open first", true)
	}
	return session, nil
}

// browserPage reads the page and clips the text to a size that is useful to a
// model without flooding the context.
func browserPage(ctx context.Context, session *livebrowser.Session) (map[string]interface{}, error) {
	page, err := session.Snapshot(ctx)
	if err != nil {
		return nil, err
	}
	return browserPagePayload(page), nil
}

// browserPagePayload clips an already captured page snapshot for a model-facing
// tool result.
func browserPagePayload(page livebrowser.Page) map[string]interface{} {
	const maxText = 3000
	truncated := false
	if len(page.Text) > maxText {
		page.Text = page.Text[:maxText]
		truncated = true
	}
	return map[string]interface{}{
		"url":       page.URL,
		"title":     page.Title,
		"text":      page.Text,
		"elements":  page.Elements,
		"truncated": truncated,
	}
}

func jsonResult(payload map[string]interface{}, isErr bool) *mcp.ToolResult {
	raw, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return textResult("encode result: "+err.Error(), true)
	}
	return textResult(string(raw), isErr)
}

func browserStringArg(args map[string]interface{}, key string) string {
	if args == nil {
		return ""
	}
	if v, ok := args[key]; ok {
		if s, ok := v.(string); ok {
			return strings.TrimSpace(s)
		}
		if v != nil {
			return strings.TrimSpace(fmt.Sprintf("%v", v))
		}
	}
	return ""
}

func browserInt64Arg(args map[string]interface{}, key string) int64 {
	if args == nil {
		return 0
	}
	switch v := args[key].(type) {
	case float64:
		return int64(v)
	case int:
		return int64(v)
	case int64:
		return v
	case json.Number:
		if n, err := v.Int64(); err == nil {
			return n
		}
	}
	return 0
}

func browserIntArg(args map[string]interface{}, key string) int {
	if args == nil {
		return 0
	}
	switch v := args[key].(type) {
	case float64:
		return int(v)
	case int:
		return v
	case int64:
		return int(v)
	case json.Number:
		if n, err := v.Int64(); err == nil {
			return int(n)
		}
	}
	return 0
}

func browserBoolArg(args map[string]interface{}, key string) bool {
	if args == nil {
		return false
	}
	switch v := args[key].(type) {
	case bool:
		return v
	case string:
		normalized := strings.ToLower(strings.TrimSpace(v))
		return normalized == "true" || normalized == "1" || normalized == "yes"
	case float64:
		return v != 0
	default:
		return false
	}
}

// registerBrowserTrafficExportTool registers browser_export_network only when
// browser.network_capture_to_traffic is enabled. It copies bounded captured
// request metadata from a live browser session into the durable traffic log
// (source "browser") without making any network request and without inventing
// headers, cookies or bodies. Pending and non-http(s) entries are reported as
// skipped.
func registerBrowserTrafficExportTool(mcpServer *mcp.Server, manager *livebrowser.Manager, store *database.TrafficStore, logger *zap.Logger) {
	if mcpServer == nil || manager == nil || store == nil {
		return
	}
	mcpServer.RegisterTool(mcp.Tool{
		Name:             builtin.ToolBrowserExportNetwork,
		ShortDescription: "Export captured browser request metadata to the traffic log",
		Description: "Copy bounded captured request metadata from a live browser session into the durable traffic log with source \"browser\". " +
			"Requires browser.network_capture: true and browser.network_capture_to_traffic: true in the server config. Only completed or failed " +
			"http/https observations are stored (method, redacted URL, status, duration, failure text); pending entries and non-http(s) URLs are " +
			"counted as skipped. Request/response headers, cookies and bodies are never captured or stored. This performs no network request and " +
			"does not verify or replay anything; exported records are observations, not proof of testing. Use since_sequence to avoid exporting the " +
			"same entries twice; limit is bounded to 100 per call.",
		InputSchema: map[string]interface{}{
			"type":     "object",
			"required": []string{"session_id"},
			"properties": map[string]interface{}{
				"session_id":     map[string]interface{}{"type": "string", "description": "Session id from browser_open."},
				"resource_type":  map[string]interface{}{"type": "string", "description": "Optional resource type filter (e.g. xhr, fetch, document, script, websocket)."},
				"method":         map[string]interface{}{"type": "string", "description": "Optional HTTP method filter (e.g. GET, POST)."},
				"state":          map[string]interface{}{"type": "string", "description": "Optional state filter: completed or failed (pending entries cannot be exported)."},
				"contains":       map[string]interface{}{"type": "string", "description": "Optional case-insensitive substring match over the redacted URL."},
				"since_sequence": map[string]interface{}{"type": "integer", "description": "Only export entries with sequence greater than this value."},
				"limit":          map[string]interface{}{"type": "integer", "description": "Maximum entries to inspect (default 100, max 100)."},
			},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		session, errResult := browserSession(manager, args)
		if errResult != nil {
			return errResult, nil
		}
		if !session.NetworkEnabled() {
			return textResult("browser network capture is disabled (set browser.network_capture: true)", true), nil
		}
		state := browserStringArg(args, "state")
		if strings.EqualFold(strings.TrimSpace(state), livebrowser.NetworkStatePending) {
			return textResult("pending network entries cannot be exported; wait until they complete or fail", true), nil
		}
		result, err := livebrowser.ExportNetworkToTraffic(ctx, session, livebrowser.NetworkQuery{
			ResourceType:  browserStringArg(args, "resource_type"),
			Method:        browserStringArg(args, "method"),
			State:         state,
			URLContains:   browserStringArg(args, "contains"),
			SinceSequence: browserInt64Arg(args, "since_sequence"),
			Limit:         browserIntArg(args, "limit"),
		}, store, time.Now().UTC())
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		if logger != nil {
			logger.Info("browser network metadata exported",
				zap.String("session_id", session.ID),
				zap.Int("ingested", result.Ingested),
			)
		}
		return jsonResult(map[string]interface{}{
			"session_id":      result.SessionID,
			"source":          result.Source,
			"ingested":        result.Ingested,
			"skipped_pending": result.SkippedPending,
			"skipped_scheme":  result.SkippedScheme,
			"matched":         result.Matched,
			"truncated":       result.Truncated,
			"latest_sequence": result.LatestSequence,
			"next_sequence":   result.NextSequence,
			"ids":             result.IDs,
			"note":            "Metadata-only observations from the browser capture; no headers, cookies or bodies were captured or stored, and nothing was replayed or verified.",
		}, false), nil
	})
}

// registerBrowserAuthCaptureTool registers browser_capture_authenticated only
// when browser.auth_capture_enabled is true (and never in hosted demo mode).
// With no session_id it performs a turnkey one-shot capture: create a throwaway
// session, inject the cookies from security.auth_session_file, navigate, read
// the page, optionally snapshot/export metadata-only network observations, and
// close the session on every path. With a session_id it injects the saved
// cookies into that existing session without navigating, for interactive use.
// Cookie values are never returned, logged or accepted from tool arguments.
func registerBrowserAuthCaptureTool(mcpServer *mcp.Server, manager *livebrowser.Manager, cfg *config.Config, store *database.TrafficStore, logger *zap.Logger) {
	if mcpServer == nil || manager == nil || cfg == nil {
		return
	}
	mcpServer.RegisterTool(mcp.Tool{
		Name:             builtin.ToolBrowserCaptureAuthenticated,
		ShortDescription: "Capture an authenticated page using the saved cookie session",
		Description: "Use the cookie session saved by `kestrel auth login` and configured through security.auth_session_file in a live browser. " +
			"Omit session_id for a turnkey one-shot capture: create a throwaway session, inject the saved cookies, navigate (same http/https, cloud-metadata, private-address, project-scope, Fetch-visible request and global-egress guard as browser_open), return the page text/elements and auth summary, then close the session. Pass session_id to inject the saved cookies into an existing live session for interactive browsing instead (no navigation). " +
			"Requires browser.auth_capture_enabled: true; cookie values are never returned or logged and the session file path cannot be supplied by the caller. " +
			"Set export: true on a one-shot capture to copy metadata-only completed/failed http(s) observations into the traffic log, which also requires browser.network_capture, browser.network_capture_to_traffic and audit:write; headers, cookies and bodies are never captured. " +
			"One-shot results are observations, not proof that any endpoint was tested or is vulnerable.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"url":             map[string]interface{}{"type": "string", "description": "Page to open for one-shot capture (http or https). Required when session_id is omitted."},
				"conversation_id": map[string]interface{}{"type": "string", "description": "Optional conversation to tie a one-shot session to."},
				"session_id":      map[string]interface{}{"type": "string", "description": "Existing live session to inject the saved cookies into instead of a one-shot capture."},
				"export":          map[string]interface{}{"type": "boolean", "description": "For one-shot capture only: export metadata-only browser network observations into the traffic log (requires the configured opt-ins and audit:write)."},
			},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		if demoguard.Global().Enabled() {
			return textResult("authenticated browser capture is unavailable in hosted demo mode", true), nil
		}
		if !cfg.Browser.AuthCaptureEnabled {
			return textResult("authenticated browser capture is not enabled in this configuration", true), nil
		}
		sessionFile := strings.TrimSpace(cfg.Security.AuthSessionFile)
		if sessionFile == "" {
			return textResult("authenticated browser capture requires security.auth_session_file", true), nil
		}
		saved, err := authsession.Load(sessionFile)
		if err != nil {
			return textResult("saved authentication session is unavailable: "+err.Error(), true), nil
		}

		export := browserBoolArg(args, "export")
		if sessionID := browserStringArg(args, "session_id"); sessionID != "" {
			if export {
				return textResult("export is only supported for one-shot capture; inject the session and then call browser_export_network", true), nil
			}
			session, errResult := browserSession(manager, args)
			if errResult != nil {
				return errResult, nil
			}
			injectCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			result, err := session.InjectAuthCookies(injectCtx, saved, time.Now().UTC())
			if err != nil {
				return textResult("error: "+err.Error(), true), nil
			}
			if logger != nil {
				logger.Info("saved authentication session injected into live browser",
					zap.String("session_id", session.ID),
					zap.Int("injected", result.Injected),
					zap.Int("skipped_expired", result.SkippedExpired),
				)
			}
			return jsonResult(map[string]interface{}{
				"session_id": session.ID,
				"auth":       result,
				"note":       "Cookies were injected into the existing session; navigate with that session id when ready.",
			}, false), nil
		}

		targetURL := browserStringArg(args, "url")
		if targetURL == "" {
			return textResult("url is required when session_id is omitted", true), nil
		}
		if export {
			if !cfg.Browser.NetworkCapture {
				return textResult("browser network capture is disabled (set browser.network_capture: true)", true), nil
			}
			if !cfg.Browser.NetworkCaptureToTraffic {
				return textResult("browser network export is not enabled in this configuration (set browser.network_capture_to_traffic: true)", true), nil
			}
			if store == nil {
				return textResult("traffic store is unavailable", true), nil
			}
		}
		conversationID := browserStringArg(args, "conversation_id")
		if conversationID == "" {
			conversationID = mcpAuthorizationConversationID(ctx)
		}
		captureCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
		defer cancel()
		result, err := livebrowser.CaptureAuthenticated(captureCtx, manager, livebrowser.AuthCaptureRequest{
			URL:            targetURL,
			ConversationID: conversationID,
			AuthSession:    saved,
			Export:         export,
			Store:          store,
			Now:            time.Now().UTC(),
		})
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		if logger != nil {
			logger.Info("authenticated browser capture completed",
				zap.String("session_id", result.SessionID),
				zap.Int("injected", result.Auth.Injected),
				zap.Int("skipped_expired", result.Auth.SkippedExpired),
			)
		}
		payload := map[string]interface{}{
			"session_id":     result.SessionID,
			"session_closed": result.SessionClosed,
			"auth":           result.Auth,
			"status":         result.Status,
			"page":           browserPagePayload(result.Page),
		}
		if result.Network != nil {
			payload["network"] = result.Network
		}
		if result.Export != nil {
			payload["export"] = result.Export
		}
		return jsonResult(payload, false), nil
	})
}
