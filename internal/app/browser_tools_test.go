package app

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"kestrel/internal/authctx"
	"kestrel/internal/database"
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
	mux := http.NewServeMux()
	mux.HandleFunc("/json/version", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"Browser": "FakeChrome/3.0"})
	})
	mux.HandleFunc("/json/list", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode([]map[string]string{{
			"type": "page", "url": "about:blank",
			"webSocketDebuggerUrl": "ws://" + r.Host + "/devtools/page/1",
		}})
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
			if msg.Method == "Network.enable" {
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
			}
			if err := conn.WriteJSON(map[string]interface{}{"id": msg.ID, "result": map[string]interface{}{}}); err != nil {
				return
			}
		}
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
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
