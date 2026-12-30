package app

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"kestrel/internal/livebrowser"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"

	"github.com/gorilla/websocket"
	"go.uber.org/zap"
)

func newSlowNavigateCDP(t *testing.T) *httptest.Server {
	t.Helper()
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	mux := http.NewServeMux()
	mux.HandleFunc("/json/version", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"Browser":              "FakeChrome/Slow",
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
			// Page.navigate never gets a reply: the tool must bound it and still
			// return the readable page via its independent snapshot context.
			if msg.Method == "Page.navigate" {
				continue
			}
			result := map[string]interface{}{}
			if msg.Method == "Target.getTargetInfo" {
				result = map[string]interface{}{"targetInfo": map[string]interface{}{
					"targetId": "page-1", "type": "page", "url": "about:blank",
				}}
			}
			if msg.Method == "Runtime.evaluate" {
				var p struct {
					Expression string `json:"expression"`
				}
				_ = json.Unmarshal(msg.Params, &p)
				out := `{"url":"https://example.com/slow","title":"Slow","text":"partial body","elements":[]}`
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
	return server
}

func TestBrowserOpenReturnsPartialPageWhenNavigationStalls(t *testing.T) {
	fake := newSlowNavigateCDP(t)
	manager := livebrowser.NewManager(livebrowser.Options{
		Enabled:         true,
		RemoteURL:       fake.URL,
		NavigateTimeout: 100 * time.Millisecond,
	})
	t.Cleanup(manager.Close)
	server := mcp.NewServer(zap.NewNop())
	registerBrowserTools(server, manager, zap.NewNop())

	start := time.Now()
	result, _, err := server.CallTool(context.Background(), builtin.ToolBrowserOpen, map[string]interface{}{
		"url": "https://example.com/slow",
	})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("browser_open result=%#v err=%v", result, err)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("browser_open took %s after stalled navigation, want bounded", elapsed)
	}
	var out struct {
		SessionID     string `json:"session_id"`
		NavigateError string `json:"navigate_error"`
		SnapshotError string `json:"snapshot_error"`
		PagePartial   bool   `json:"page_partial"`
		Page          *struct {
			URL  string `json:"url"`
			Text string `json:"text"`
		} `json:"page"`
	}
	if err := json.Unmarshal([]byte(toolResultText(result)), &out); err != nil {
		t.Fatalf("decode browser_open output: %v\n%s", err, toolResultText(result))
	}
	if out.SessionID == "" || !strings.Contains(out.NavigateError, "did not complete within") {
		t.Fatalf("browser_open did not report bounded navigation error: %+v", out)
	}
	if out.SnapshotError != "" || out.Page == nil || out.Page.Text != "partial body" || !out.PagePartial {
		t.Fatalf("browser_open did not return the readable partial page: %+v", out)
	}
}
