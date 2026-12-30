package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"kestrel/internal/authctx"
	"kestrel/internal/authsession"
	"kestrel/internal/config"
	"kestrel/internal/database"
	"kestrel/internal/demoguard"
	"kestrel/internal/livebrowser"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"
	"kestrel/internal/traffic"

	"github.com/gorilla/websocket"
	"go.uber.org/zap"
)

func newBrowserToolFakeCDP(t *testing.T) *httptest.Server {
	t.Helper()
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	var mu sync.Mutex
	pageURL := "about:blank"
	var setCookies []map[string]interface{}
	mux := http.NewServeMux()
	mux.HandleFunc("/json/version", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"Browser":              "FakeChrome/3.0",
			"webSocketDebuggerUrl": "ws://" + r.Host + "/devtools/browser/1",
		})
	})
	mux.HandleFunc("/json/list", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode([]map[string]string{{
			"type": "page", "url": "about:blank",
			"webSocketDebuggerUrl": "ws://" + r.Host + "/devtools/page/1",
		}})
	})
	mux.HandleFunc("/devtools/browser/1", func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		for {
			var msg struct {
				ID int64 `json:"id"`
			}
			if err := conn.ReadJSON(&msg); err != nil {
				return
			}
			if err := conn.WriteJSON(map[string]interface{}{"id": msg.ID, "result": map[string]interface{}{}}); err != nil {
				return
			}
		}
	})
	mux.HandleFunc("/devtools/page/1", func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		for {
			var msg struct {
				ID     int64           `json:"id"`
				Method string          `json:"method"`
				Params json.RawMessage `json:"params"`
			}
			if err := conn.ReadJSON(&msg); err != nil {
				return
			}
			result := map[string]interface{}{}
			switch msg.Method {
			case "Target.getTargetInfo":
				result = map[string]interface{}{"targetInfo": map[string]interface{}{
					"targetId": "page-1", "type": "page", "url": "about:blank",
				}}
			case "Network.enable":
				for _, ev := range []map[string]interface{}{
					{"method": "Network.requestWillBeSent", "params": map[string]interface{}{
						"requestId": "r1", "type": "XHR",
						"request": map[string]interface{}{"url": "https://example.com/api/orders?token=secret", "method": "GET"},
					}},
					{"method": "Network.responseReceived", "params": map[string]interface{}{
						"requestId": "r1",
						"response":  map[string]interface{}{"status": 200, "mimeType": "application/json"},
					}},
					{"method": "Network.loadingFinished", "params": map[string]interface{}{"requestId": "r1"}},
				} {
					if err := conn.WriteJSON(ev); err != nil {
						return
					}
				}
			case "Network.setCookies":
				var p struct {
					Cookies []map[string]interface{} `json:"cookies"`
				}
				_ = json.Unmarshal(msg.Params, &p)
				mu.Lock()
				setCookies = append([]map[string]interface{}(nil), p.Cookies...)
				mu.Unlock()
			case "Page.navigate":
				var p struct {
					URL string `json:"url"`
				}
				_ = json.Unmarshal(msg.Params, &p)
				mu.Lock()
				pageURL = p.URL
				mu.Unlock()
				result = map[string]interface{}{"frameId": "F1"}
			case "Runtime.evaluate":
				var p struct {
					Expression string `json:"expression"`
				}
				_ = json.Unmarshal(msg.Params, &p)
				mu.Lock()
				currentURL := pageURL
				mu.Unlock()
				out := fmt.Sprintf(`{"url":%q,"title":"Fake","text":"authenticated body","elements":[]}`, currentURL)
				if strings.Contains(p.Expression, "readyState") {
					out = "complete"
				}
				result = map[string]interface{}{"result": map[string]interface{}{"value": out}}
			}
			if err := conn.WriteJSON(map[string]interface{}{"id": msg.ID, "result": result}); err != nil {
				return
			}
		}
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	t.Cleanup(func() {
		mu.Lock()
		defer mu.Unlock()
		_ = setCookies
	})
	return server
}

func TestBrowserNetworkToolAndAuthorization(t *testing.T) {
	fake := newBrowserToolFakeCDP(t)

	manager := livebrowser.NewManager(livebrowser.Options{Enabled: true, RemoteURL: fake.URL, NetworkCapture: true})
	t.Cleanup(manager.Close)
	session, err := manager.Create(context.Background(), "conv-1")
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	server := mcp.NewServer(zap.NewNop())
	registerBrowserTools(server, manager, zap.NewNop())
	if !server.ToolExists(builtin.ToolBrowserNetwork) {
		t.Fatal("browser_network tool not registered")
	}

	result, _, err := server.CallTool(context.Background(), builtin.ToolBrowserNetwork, map[string]interface{}{
		"session_id": session.ID, "resource_type": "xhr", "contains": "/api/orders", "limit": 10,
	})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("browser_network result=%#v err=%v", result, err)
	}
	var out struct {
		SessionID string                     `json:"session_id"`
		Enabled   bool                       `json:"enabled"`
		Count     int                        `json:"count"`
		Entries   []livebrowser.NetworkEntry `json:"entries"`
	}
	if err := json.Unmarshal([]byte(toolResultText(result)), &out); err != nil {
		t.Fatalf("decode browser_network output: %v", err)
	}
	if out.SessionID != session.ID || !out.Enabled || out.Count != 1 || len(out.Entries) != 1 {
		t.Fatalf("browser_network output = %+v", out)
	}
	if e := out.Entries[0]; e.Status != 200 || e.State != livebrowser.NetworkStateCompleted ||
		strings.Contains(e.URL, "secret") || !strings.Contains(e.URL, "token=") {
		t.Fatalf("network entry = %+v", e)
	}

	// With capture off, the tool is honest about the disabled feature rather
	// than returning an empty list that looks like no traffic.
	quietManager := livebrowser.NewManager(livebrowser.Options{Enabled: true, RemoteURL: fake.URL})
	t.Cleanup(quietManager.Close)
	quietSession, err := quietManager.Create(context.Background(), "")
	if err != nil {
		t.Fatalf("create quiet session: %v", err)
	}
	quietServer := mcp.NewServer(zap.NewNop())
	registerBrowserTools(quietServer, quietManager, zap.NewNop())
	quietResult, _, err := quietServer.CallTool(context.Background(), builtin.ToolBrowserNetwork, map[string]interface{}{"session_id": quietSession.ID})
	if err != nil || quietResult == nil || quietResult.IsError {
		t.Fatalf("disabled browser_network result=%#v err=%v", quietResult, err)
	}
	var quietOut struct {
		Enabled bool                       `json:"enabled"`
		Reason  string                     `json:"reason"`
		Entries []livebrowser.NetworkEntry `json:"entries"`
	}
	if err := json.Unmarshal([]byte(toolResultText(quietResult)), &quietOut); err != nil {
		t.Fatal(err)
	}
	if quietOut.Enabled || quietOut.Reason == "" || quietOut.Entries == nil || len(quietOut.Entries) != 0 {
		t.Fatalf("disabled browser_network output = %+v", quietOut)
	}

	// Reading captured traffic needs browser:read, not browser:control.
	authorize := mcpToolAuthorizer(nil)
	reader := authctx.WithPrincipal(context.Background(), authctx.NewPrincipal("u1", "reader", "all", map[string]bool{"browser:read": true}))
	if err := authorize(reader, builtin.ToolBrowserNetwork, map[string]interface{}{"session_id": session.ID}); err != nil {
		t.Fatalf("browser:read principal denied: %v", err)
	}
	other := authctx.WithPrincipal(context.Background(), authctx.NewPrincipal("u2", "other", "all", map[string]bool{"project:read": true}))
	if err := authorize(other, builtin.ToolBrowserNetwork, map[string]interface{}{"session_id": session.ID}); err == nil {
		t.Fatal("principal without browser:read allowed browser_network")
	}
}

func TestBrowserExportNetworkToolAndAuthorization(t *testing.T) {
	fake := newBrowserToolFakeCDP(t)
	manager := livebrowser.NewManager(livebrowser.Options{Enabled: true, RemoteURL: fake.URL, NetworkCapture: true})
	t.Cleanup(manager.Close)
	session, err := manager.Create(context.Background(), "conv-export")
	if err != nil {
		t.Fatalf("create session: %v", err)
	}

	db, err := database.NewDB(filepath.Join(t.TempDir(), "browser-export-tool.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	store := database.NewTrafficStore(db, 0)
	server := mcp.NewServer(zap.NewNop())
	registerBrowserTrafficExportTool(server, manager, store, zap.NewNop())
	if !server.ToolExists(builtin.ToolBrowserExportNetwork) {
		t.Fatal("browser_export_network tool not registered")
	}

	result, _, err := server.CallTool(context.Background(), builtin.ToolBrowserExportNetwork, map[string]interface{}{
		"session_id": session.ID,
	})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("browser_export_network result=%#v err=%v", result, err)
	}
	var out struct {
		SessionID      string   `json:"session_id"`
		Source         string   `json:"source"`
		Ingested       int      `json:"ingested"`
		SkippedPending int      `json:"skipped_pending"`
		NextSequence   int64    `json:"next_sequence"`
		IDs            []string `json:"ids"`
	}
	if err := json.Unmarshal([]byte(toolResultText(result)), &out); err != nil {
		t.Fatalf("decode browser_export_network output: %v", err)
	}
	if out.SessionID != session.ID || out.Source != livebrowser.TrafficSourceBrowser || out.Ingested != 1 ||
		out.SkippedPending != 0 || out.NextSequence != 1 || len(out.IDs) != 1 {
		t.Fatalf("browser_export_network output = %+v", out)
	}
	stored, err := store.List(context.Background(), traffic.Filter{Source: livebrowser.TrafficSourceBrowser})
	if err != nil || len(stored) != 1 {
		t.Fatalf("stored browser traffic = %d err=%v", len(stored), err)
	}
	if ex := stored[0]; ex.Status != 200 || !strings.Contains(ex.URL, "token=") || strings.Contains(ex.URL, "secret") ||
		len(ex.RequestHeaders) != 0 || len(ex.ResponseHeaders) != 0 || ex.RequestBody != "" || ex.ResponseBody != "" {
		t.Fatalf("stored exchange = %+v", ex)
	}

	authorize := mcpToolAuthorizer(nil)
	allowed := authctx.WithPrincipal(context.Background(), authctx.NewPrincipal("u1", "operator", "all", map[string]bool{
		"browser:control": true, "audit:write": true,
	}))
	if err := authorize(allowed, builtin.ToolBrowserExportNetwork, map[string]interface{}{"session_id": session.ID}); err != nil {
		t.Fatalf("browser:control+audit:write denied: %v", err)
	}
	onlyControl := authctx.WithPrincipal(context.Background(), authctx.NewPrincipal("u2", "control", "all", map[string]bool{
		"browser:control": true,
	}))
	if err := authorize(onlyControl, builtin.ToolBrowserExportNetwork, map[string]interface{}{"session_id": session.ID}); err == nil {
		t.Fatal("principal without audit:write allowed browser_export_network")
	}
	onlyRead := authctx.WithPrincipal(context.Background(), authctx.NewPrincipal("u3", "reader", "all", map[string]bool{
		"browser:read": true, "audit:write": true,
	}))
	if err := authorize(onlyRead, builtin.ToolBrowserExportNetwork, map[string]interface{}{"session_id": session.ID}); err == nil {
		t.Fatal("principal without browser:control allowed browser_export_network")
	}
}

func writeBrowserToolAuthSession(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "auth-session.json")
	sess := &authsession.Session{
		Version:   authsession.SessionVersion,
		CreatedAt: time.Now().UTC(),
		LoginURL:  "https://app.example.com/login",
		Cookies: []authsession.SavedCookie{
			{Name: "sid", Value: "mcp-secret-value", Path: "/app", Secure: true, HTTPOnly: true},
		},
	}
	if err := authsession.Save(path, sess); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestBrowserAuthCaptureToolOneShotExportAndAuthorization(t *testing.T) {
	fake := newBrowserToolFakeCDP(t)
	manager := livebrowser.NewManager(livebrowser.Options{Enabled: true, RemoteURL: fake.URL, NetworkCapture: true})
	t.Cleanup(manager.Close)
	db, err := database.NewDB(filepath.Join(t.TempDir(), "browser-auth-tool.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	store := database.NewTrafficStore(db, 0)
	cfg := &config.Config{
		Browser: config.BrowserConfig{
			Enabled:                 true,
			NetworkCapture:          true,
			NetworkCaptureToTraffic: true,
			AuthCaptureEnabled:      true,
		},
	}
	cfg.Security.AuthSessionFile = writeBrowserToolAuthSession(t)
	server := mcp.NewServer(zap.NewNop())
	registerBrowserAuthCaptureTool(server, manager, cfg, store, zap.NewNop())
	if !server.ToolExists(builtin.ToolBrowserCaptureAuthenticated) {
		t.Fatal("browser_capture_authenticated tool not registered")
	}

	result, _, err := server.CallTool(context.Background(), builtin.ToolBrowserCaptureAuthenticated, map[string]interface{}{
		"url": "https://example.com/app", "export": true,
	})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("browser_capture_authenticated result=%#v err=%v", result, err)
	}
	text := toolResultText(result)
	if strings.Contains(text, "mcp-secret-value") {
		t.Fatalf("tool output leaked cookie value: %s", text)
	}
	var out struct {
		SessionID     string                           `json:"session_id"`
		SessionClosed bool                             `json:"session_closed"`
		Auth          livebrowser.AuthInjectionResult  `json:"auth"`
		Page          map[string]interface{}           `json:"page"`
		Network       *livebrowser.NetworkSnapshot     `json:"network"`
		Export        *livebrowser.NetworkExportResult `json:"export"`
	}
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("decode output: %v", err)
	}
	if out.SessionID == "" || !out.SessionClosed {
		t.Fatalf("one-shot output = %+v", out)
	}
	if out.Auth.Injected != 1 || out.Auth.LoginHost != "app.example.com" || len(out.Auth.Cookies) != 1 {
		t.Fatalf("auth output = %+v", out.Auth)
	}
	if out.Page["url"] != "https://example.com/app" || out.Page["text"] != "authenticated body" {
		t.Fatalf("page output = %+v", out.Page)
	}
	if out.Network == nil || out.Network.Count != 1 {
		t.Fatalf("network output = %+v", out.Network)
	}
	if out.Export == nil || out.Export.Ingested != 1 || out.Export.Source != livebrowser.TrafficSourceBrowser {
		t.Fatalf("export output = %+v", out.Export)
	}
	if len(manager.List()) != 0 {
		t.Fatalf("one-shot tool left session open: %+v", manager.List())
	}
	stored, err := store.List(context.Background(), traffic.Filter{Source: livebrowser.TrafficSourceBrowser})
	if err != nil || len(stored) != 1 {
		t.Fatalf("stored traffic = %d err=%v", len(stored), err)
	}
	if ex := stored[0]; ex.Status != 200 || strings.Contains(ex.URL, "secret") || !strings.Contains(ex.URL, "token=") ||
		len(ex.RequestHeaders) != 0 || len(ex.ResponseHeaders) != 0 || ex.RequestBody != "" || ex.ResponseBody != "" {
		t.Fatalf("stored exchange = %+v", ex)
	}

	// Without a target URL the one-shot tool fails closed.
	noURL, _, err := server.CallTool(context.Background(), builtin.ToolBrowserCaptureAuthenticated, map[string]interface{}{})
	if err != nil || noURL == nil || !noURL.IsError {
		t.Fatalf("missing url result=%#v err=%v", noURL, err)
	}

	// Export requires both existing capture flags.
	cfg.Browser.NetworkCaptureToTraffic = false
	noExport, _, err := server.CallTool(context.Background(), builtin.ToolBrowserCaptureAuthenticated, map[string]interface{}{
		"url": "https://example.com/app", "export": true,
	})
	if err != nil || noExport == nil || !noExport.IsError || !strings.Contains(toolResultText(noExport), "not enabled") {
		t.Fatalf("export flag off result=%#v err=%v", noExport, err)
	}
	cfg.Browser.NetworkCaptureToTraffic = true

	// Registration-time flag is enforced again inside the tool.
	cfg.Browser.AuthCaptureEnabled = false
	disabled, _, err := server.CallTool(context.Background(), builtin.ToolBrowserCaptureAuthenticated, map[string]interface{}{
		"url": "https://example.com/app",
	})
	if err != nil || disabled == nil || !disabled.IsError || !strings.Contains(toolResultText(disabled), "not enabled") {
		t.Fatalf("disabled flag result=%#v err=%v", disabled, err)
	}
	cfg.Browser.AuthCaptureEnabled = true

	// Demo mode refuses the tool even when configured.
	previous := demoguard.Global()
	demoguard.SetGlobal(demoguard.New(demoguard.Config{Enabled: true}))
	t.Cleanup(func() { demoguard.SetGlobal(previous) })
	demoResult, _, err := server.CallTool(context.Background(), builtin.ToolBrowserCaptureAuthenticated, map[string]interface{}{
		"url": "https://example.com/app",
	})
	if err != nil || demoResult == nil || !demoResult.IsError || !strings.Contains(toolResultText(demoResult), "demo") {
		t.Fatalf("demo result=%#v err=%v", demoResult, err)
	}
	demoguard.SetGlobal(previous)

	// Authorization: one-shot capture needs browser:control; export adds
	// audit:write, and a string "true" counts as export too.
	authorize := mcpToolAuthorizer(nil)
	control := authctx.WithPrincipal(context.Background(), authctx.NewPrincipal("u1", "control", "all", map[string]bool{
		"browser:control": true,
	}))
	if err := authorize(control, builtin.ToolBrowserCaptureAuthenticated, map[string]interface{}{"url": "https://example.com/app"}); err != nil {
		t.Fatalf("browser:control denied one-shot capture: %v", err)
	}
	if err := authorize(control, builtin.ToolBrowserCaptureAuthenticated, map[string]interface{}{"url": "https://example.com/app", "export": true}); err == nil {
		t.Fatal("browser:control without audit:write allowed export")
	}
	if err := authorize(control, builtin.ToolBrowserCaptureAuthenticated, map[string]interface{}{"url": "https://example.com/app", "export": "true"}); err == nil {
		t.Fatal("string export=true bypassed audit:write")
	}
	withAudit := authctx.WithPrincipal(context.Background(), authctx.NewPrincipal("u2", "auditor", "all", map[string]bool{
		"browser:control": true, "audit:write": true,
	}))
	if err := authorize(withAudit, builtin.ToolBrowserCaptureAuthenticated, map[string]interface{}{"url": "https://example.com/app", "export": true}); err != nil {
		t.Fatalf("browser:control+audit:write denied export: %v", err)
	}
	reader := authctx.WithPrincipal(context.Background(), authctx.NewPrincipal("u3", "reader", "all", map[string]bool{
		"browser:read": true,
	}))
	if err := authorize(reader, builtin.ToolBrowserCaptureAuthenticated, map[string]interface{}{"url": "https://example.com/app"}); err == nil {
		t.Fatal("browser:read allowed authenticated capture")
	}
}

func TestBrowserAuthCaptureToolInjectsExistingSession(t *testing.T) {
	fake := newBrowserToolFakeCDP(t)
	manager := livebrowser.NewManager(livebrowser.Options{Enabled: true, RemoteURL: fake.URL})
	t.Cleanup(manager.Close)
	session, err := manager.Create(context.Background(), "conv-session")
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	cfg := &config.Config{
		Browser: config.BrowserConfig{Enabled: true, AuthCaptureEnabled: true},
	}
	cfg.Security.AuthSessionFile = writeBrowserToolAuthSession(t)
	server := mcp.NewServer(zap.NewNop())
	registerBrowserAuthCaptureTool(server, manager, cfg, nil, zap.NewNop())

	result, _, err := server.CallTool(context.Background(), builtin.ToolBrowserCaptureAuthenticated, map[string]interface{}{
		"session_id": session.ID,
	})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("session inject result=%#v err=%v", result, err)
	}
	text := toolResultText(result)
	if strings.Contains(text, "mcp-secret-value") {
		t.Fatalf("session inject output leaked cookie value: %s", text)
	}
	var out struct {
		SessionID string                          `json:"session_id"`
		Auth      livebrowser.AuthInjectionResult `json:"auth"`
	}
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatal(err)
	}
	if out.SessionID != session.ID || out.Auth.Injected != 1 || out.Auth.LoginHost != "app.example.com" {
		t.Fatalf("session inject output = %+v", out)
	}
	if len(manager.List()) != 1 {
		t.Fatalf("session inject closed existing session: %+v", manager.List())
	}

	// Export is rejected for an existing-session injection; use the separate
	// export tool after interactively browsing.
	exported, _, err := server.CallTool(context.Background(), builtin.ToolBrowserCaptureAuthenticated, map[string]interface{}{
		"session_id": session.ID, "export": true,
	})
	if err != nil || exported == nil || !exported.IsError || !strings.Contains(toolResultText(exported), "one-shot") {
		t.Fatalf("session inject export result=%#v err=%v", exported, err)
	}

	// Missing session file fails closed without touching the browser.
	cfg.Security.AuthSessionFile = ""
	missing, _, err := server.CallTool(context.Background(), builtin.ToolBrowserCaptureAuthenticated, map[string]interface{}{
		"session_id": session.ID,
	})
	if err != nil || missing == nil || !missing.IsError || !strings.Contains(toolResultText(missing), "auth_session_file") {
		t.Fatalf("missing session file result=%#v err=%v", missing, err)
	}
}

func TestBoundaryAuthCaptureToolRegisteredOnlyWhenEnabled(t *testing.T) {
	previous := demoguard.Global()
	demoguard.SetGlobal(nil)
	t.Cleanup(func() { demoguard.SetGlobal(previous) })
	sessionPath := writeBrowserToolAuthSession(t)
	env := newBoundaryAppEnv(t, false, func(cfg *config.Config) {
		cfg.Browser.AuthCaptureEnabled = true
		cfg.Security.AuthSessionFile = sessionPath
	})
	rec := env.request(t, http.MethodGet, "/api/healthz", "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("healthz = %d: %s", rec.Code, rec.Body.String())
	}
	var health struct {
		Tools []string `json:"tools"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &health); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, name := range health.Tools {
		if name == builtin.ToolBrowserCaptureAuthenticated {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("auth capture enabled health tools did not include %s", builtin.ToolBrowserCaptureAuthenticated)
	}

	// The route exists and refuses fail-closed with 503 while the browser
	// itself is disabled, rather than pretending a capture happened.
	rec = env.request(t, http.MethodPost, "/api/browser/auth-capture", env.token, `{"url":"https://example.com/"}`)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("disabled browser auth capture = %d: %s", rec.Code, rec.Body.String())
	}
}
