package handler

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"kestrel/internal/authsession"
	"kestrel/internal/database"
	"kestrel/internal/demoguard"
	"kestrel/internal/livebrowser"
	"kestrel/internal/security"
	"kestrel/internal/traffic"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"go.uber.org/zap"
)

// browserFakeCDP is a minimal DevTools endpoint for handler tests: it answers
// the commands a session issues and records what it saw.
type browserFakeCDP struct {
	server   *httptest.Server
	upgrader websocket.Upgrader

	mu                sync.Mutex
	pageURL           string
	calls             []string
	setCookies        []map[string]interface{}
	failSetCookies    bool
	navigateErrorText string
}

func newBrowserFakeCDP(t *testing.T) *browserFakeCDP {
	t.Helper()
	f := &browserFakeCDP{
		upgrader: websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }},
		pageURL:  "about:blank",
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/json/version", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"Browser":              "FakeChrome/2.0",
			"webSocketDebuggerUrl": "ws://" + r.Host + "/devtools/browser/1",
		})
	})
	mux.HandleFunc("/json/list", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode([]map[string]string{{
			"type": "page", "url": "about:blank",
			"webSocketDebuggerUrl": "ws://" + r.Host + "/devtools/page/1",
		}})
	})
	mux.HandleFunc("/devtools/page/1", f.serve)
	mux.HandleFunc("/devtools/browser/1", f.serveBrowser)
	f.server = httptest.NewServer(mux)
	t.Cleanup(f.server.Close)
	return f
}

func (f *browserFakeCDP) serveBrowser(w http.ResponseWriter, r *http.Request) {
	conn, err := f.upgrader.Upgrade(w, r, nil)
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
}

func (f *browserFakeCDP) serve(w http.ResponseWriter, r *http.Request) {
	conn, err := f.upgrader.Upgrade(w, r, nil)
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
		f.mu.Lock()
		f.calls = append(f.calls, msg.Method)
		failSetCookies := f.failSetCookies
		f.mu.Unlock()

		if msg.Method == "Network.setCookies" {
			var p struct {
				Cookies []map[string]interface{} `json:"cookies"`
			}
			_ = json.Unmarshal(msg.Params, &p)
			f.mu.Lock()
			f.setCookies = append([]map[string]interface{}(nil), p.Cookies...)
			f.mu.Unlock()
			if failSetCookies {
				_ = conn.WriteJSON(map[string]interface{}{
					"id": msg.ID, "error": map[string]interface{}{"code": -32000, "message": "set cookies failed"},
				})
				continue
			}
		}

		result := map[string]interface{}{}
		var events []map[string]interface{}
		switch msg.Method {
		case "Target.getTargetInfo":
			f.mu.Lock()
			pageURL := f.pageURL
			f.mu.Unlock()
			result = map[string]interface{}{"targetInfo": map[string]interface{}{
				"targetId": "page-1", "type": "page", "url": pageURL,
			}}
		case "Page.navigate":
			var p struct {
				URL string `json:"url"`
			}
			_ = json.Unmarshal(msg.Params, &p)
			f.mu.Lock()
			navigateErrorText := f.navigateErrorText
			if navigateErrorText == "" {
				f.pageURL = p.URL
			}
			f.mu.Unlock()
			if navigateErrorText != "" {
				result = map[string]interface{}{"frameId": "F1", "errorText": navigateErrorText}
				break
			}
			result = map[string]interface{}{"frameId": "F1"}
			events = []map[string]interface{}{
				{"method": "Network.requestWillBeSent", "params": map[string]interface{}{
					"requestId": "req-1", "type": "XHR",
					"request": map[string]interface{}{"url": "https://example.com/api/items?token=secret", "method": "GET"},
				}},
				{"method": "Network.responseReceived", "params": map[string]interface{}{
					"requestId": "req-1",
					"response":  map[string]interface{}{"status": 200, "mimeType": "application/json"},
				}},
				{"method": "Network.loadingFinished", "params": map[string]interface{}{
					"requestId": "req-1", "encodedDataLength": 42,
				}},
			}
		case "Runtime.evaluate":
			var p struct {
				Expression string `json:"expression"`
			}
			_ = json.Unmarshal(msg.Params, &p)
			f.mu.Lock()
			page := fmt.Sprintf(`{"url":%q,"title":"Fake","text":"hello from the fake page","elements":[{"tag":"input","type":"text","text":"name","x":40,"y":80,"width":120,"height":24}]}`, f.pageURL)
			f.mu.Unlock()
			out := page
			if strings.Contains(p.Expression, "readyState") {
				out = "complete"
			}
			result = map[string]interface{}{"result": map[string]interface{}{"value": out}}
		case "Page.captureScreenshot":
			result = map[string]interface{}{"data": base64.StdEncoding.EncodeToString([]byte("JPEGDATA"))}
		}
		// Emit page events before the command response so a caller that observes
		// the completed navigation is guaranteed the events were processed.
		for _, ev := range events {
			if err := conn.WriteJSON(ev); err != nil {
				return
			}
		}
		if err := conn.WriteJSON(map[string]interface{}{"id": msg.ID, "result": result}); err != nil {
			return
		}
	}
}

func newBrowserRouter(t *testing.T) (*gin.Engine, *browserFakeCDP) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	fake := newBrowserFakeCDP(t)
	manager := livebrowser.NewManager(livebrowser.Options{Enabled: true, RemoteURL: fake.server.URL, NetworkCapture: true})
	t.Cleanup(manager.Close)
	h := NewBrowserHandler(manager, zap.NewNop())

	router := gin.New()
	router.GET("/browser", h.List)
	router.POST("/browser", h.Create)
	router.GET("/browser/:id", h.Get)
	router.DELETE("/browser/:id", h.Close)
	router.GET("/browser/:id/snapshot", h.Snapshot)
	router.GET("/browser/:id/network", h.Network)
	router.GET("/browser/:id/frame", h.Frame)
	router.POST("/browser/:id/navigate", h.Navigate)
	router.POST("/browser/:id/control", h.Control)
	router.POST("/browser/:id/input", h.Input)
	return router, fake
}

func doJSON(t *testing.T, router *gin.Engine, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	return w
}

func TestBrowserHandler_Unavailable(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for name, manager := range map[string]*livebrowser.Manager{
		"nil":        nil,
		"disabled":   livebrowser.NewManager(livebrowser.Options{}),
		"no browser": livebrowser.NewManager(livebrowser.Options{Enabled: true, Binary: "/nonexistent"}),
	} {
		t.Run(name, func(t *testing.T) {
			h := NewBrowserHandler(manager, zap.NewNop())
			router := gin.New()
			router.GET("/browser", h.List)
			router.POST("/browser", h.Create)
			router.GET("/browser/x/frame", h.Frame)
			router.GET("/browser/x/network", h.Network)
			// The list endpoint always answers, so the console can explain why
			// the feature is off; everything that needs a session refuses.
			w := doJSON(t, router, http.MethodGet, "/browser", "")
			if manager == nil {
				if w.Code != http.StatusServiceUnavailable {
					t.Fatalf("nil manager list = %d, want 503", w.Code)
				}
			} else {
				if w.Code != http.StatusOK {
					t.Fatalf("list = %d, want 200: %s", w.Code, w.Body.String())
				}
				var listed struct {
					Available bool   `json:"available"`
					Reason    string `json:"reason"`
				}
				_ = json.Unmarshal(w.Body.Bytes(), &listed)
				if listed.Available || listed.Reason == "" {
					t.Fatalf("list = %+v, want unavailable with a reason", listed)
				}
			}
			for _, tc := range []struct{ method, path, body string }{
				{http.MethodPost, "/browser", ""},
				{http.MethodGet, "/browser/x/frame", ""},
				{http.MethodGet, "/browser/x/network", ""},
			} {
				w := doJSON(t, router, tc.method, tc.path, tc.body)
				if w.Code != http.StatusServiceUnavailable {
					t.Fatalf("%s %s = %d, want 503: %s", tc.method, tc.path, w.Code, w.Body.String())
				}
			}
		})
	}
}

func TestBrowserHandler_Lifecycle(t *testing.T) {
	router, fake := newBrowserRouter(t)

	w := doJSON(t, router, http.MethodGet, "/browser", "")
	if w.Code != http.StatusOK {
		t.Fatalf("list = %d: %s", w.Code, w.Body.String())
	}
	var listed struct {
		Enabled   bool `json:"enabled"`
		Available bool `json:"available"`
		Count     int  `json:"count"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &listed); err != nil {
		t.Fatal(err)
	}
	if !listed.Enabled || !listed.Available || listed.Count != 0 {
		t.Fatalf("listed = %+v", listed)
	}

	w = doJSON(t, router, http.MethodPost, "/browser", `{"conversation_id":"conv-9"}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("create = %d: %s", w.Code, w.Body.String())
	}
	var created livebrowser.Status
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.ID == "" || created.ConversationID != "conv-9" || created.Controller != livebrowser.ControllerAgent {
		t.Fatalf("created = %+v", created)
	}

	w = doJSON(t, router, http.MethodPost, "/browser/"+created.ID+"/navigate", `{"url":"https://example.com/app"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("navigate = %d: %s", w.Code, w.Body.String())
	}
	var afterNav livebrowser.Status
	_ = json.Unmarshal(w.Body.Bytes(), &afterNav)
	if afterNav.URL != "https://example.com/app" {
		t.Fatalf("status after navigate = %+v", afterNav)
	}

	// A click can move the page behind the session's back; reading the status
	// must refresh it instead of returning the stale address.
	fake.mu.Lock()
	fake.pageURL = "https://example.com/moved"
	fake.mu.Unlock()
	w = doJSON(t, router, http.MethodGet, "/browser/"+created.ID, "")
	var moved livebrowser.Status
	_ = json.Unmarshal(w.Body.Bytes(), &moved)
	if w.Code != http.StatusOK || moved.URL != "https://example.com/moved" {
		t.Fatalf("status refresh = %d %+v", w.Code, moved)
	}
	// Put the fake page back for the snapshot checks below.
	fake.mu.Lock()
	fake.pageURL = "https://example.com/app"
	fake.mu.Unlock()

	w = doJSON(t, router, http.MethodGet, "/browser/"+created.ID+"/snapshot", "")
	if w.Code != http.StatusOK {
		t.Fatalf("snapshot = %d: %s", w.Code, w.Body.String())
	}
	var snap struct {
		URL      string `json:"url"`
		Text     string `json:"text"`
		Elements []struct {
			Tag string `json:"tag"`
			X   int    `json:"x"`
			Y   int    `json:"y"`
		} `json:"elements"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &snap)
	if snap.URL != "https://example.com/app" || !strings.Contains(snap.Text, "hello from the fake page") {
		t.Fatalf("snapshot = %+v", snap)
	}
	if len(snap.Elements) == 0 || snap.Elements[0].Tag == "" {
		t.Fatalf("snapshot has no positioned elements: %+v", snap)
	}

	w = doJSON(t, router, http.MethodGet, "/browser/"+created.ID+"/network?resource_type=xhr&method=get&contains=/api/items&limit=10", "")
	if w.Code != http.StatusOK {
		t.Fatalf("network = %d: %s", w.Code, w.Body.String())
	}
	var netSnap livebrowser.NetworkSnapshot
	if err := json.Unmarshal(w.Body.Bytes(), &netSnap); err != nil {
		t.Fatal(err)
	}
	if !netSnap.Enabled || netSnap.Count != 1 || netSnap.Entries[0].Status != 200 ||
		netSnap.Entries[0].MimeType != "application/json" || strings.Contains(netSnap.Entries[0].URL, "secret") {
		t.Fatalf("network snapshot = %+v", netSnap)
	}

	w = doJSON(t, router, http.MethodGet, "/browser/"+created.ID+"/frame", "")
	if w.Code != http.StatusOK || w.Body.String() != "JPEGDATA" {
		t.Fatalf("frame = %d %q", w.Code, w.Body.String())
	}
	if ct := w.Header().Get("Content-Type"); ct != "image/jpeg" {
		t.Fatalf("frame content type = %q", ct)
	}

	// Input is refused while the agent holds control; the operator takes over.
	w = doJSON(t, router, http.MethodPost, "/browser/"+created.ID+"/input", `{"type":"type","text":"hi"}`)
	if w.Code != http.StatusConflict {
		t.Fatalf("operator input before take-over = %d: %s", w.Code, w.Body.String())
	}
	w = doJSON(t, router, http.MethodPost, "/browser/"+created.ID+"/control", `{"controller":"operator"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("take-over = %d: %s", w.Code, w.Body.String())
	}
	w = doJSON(t, router, http.MethodPost, "/browser/"+created.ID+"/input", `{"type":"type","text":"hi"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("operator input after take-over = %d: %s", w.Code, w.Body.String())
	}
	w = doJSON(t, router, http.MethodPost, "/browser/"+created.ID+"/control", `{"controller":"robot"}`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("unknown controller = %d: %s", w.Code, w.Body.String())
	}

	if w = doJSON(t, router, http.MethodDelete, "/browser/"+created.ID, ""); w.Code != http.StatusOK {
		t.Fatalf("close = %d: %s", w.Code, w.Body.String())
	}
	if w = doJSON(t, router, http.MethodGet, "/browser/"+created.ID, ""); w.Code != http.StatusNotFound {
		t.Fatalf("get after close = %d", w.Code)
	}
}

func TestBrowserHandler_NavigateRefusals(t *testing.T) {
	router, fake := newBrowserRouter(t)
	w := doJSON(t, router, http.MethodPost, "/browser", "")
	if w.Code != http.StatusCreated {
		t.Fatalf("create = %d: %s", w.Code, w.Body.String())
	}
	var created livebrowser.Status
	_ = json.Unmarshal(w.Body.Bytes(), &created)

	for _, target := range []string{
		`{"url":"http://169.254.169.254/latest/meta-data/"}`,
		`{"url":"http://127.0.0.1:22/"}`,
		`{"url":"file:///etc/passwd"}`,
		`{"url":""}`,
	} {
		w = doJSON(t, router, http.MethodPost, "/browser/"+created.ID+"/navigate", target)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("navigate %s = %d, want 400: %s", target, w.Code, w.Body.String())
		}
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	for _, call := range fake.calls {
		if call == "Page.navigate" {
			t.Fatal("a refused URL reached the browser")
		}
	}
}

func TestBrowserHandler_UnknownSession(t *testing.T) {
	router, _ := newBrowserRouter(t)
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodGet, "/browser/nope", ""},
		{http.MethodPost, "/browser/nope/navigate", `{"url":"https://example.com"}`},
		{http.MethodGet, "/browser/nope/snapshot", ""},
		{http.MethodGet, "/browser/nope/network", ""},
		{http.MethodGet, "/browser/nope/frame", ""},
		{http.MethodPost, "/browser/nope/control", `{"controller":"operator"}`},
		{http.MethodPost, "/browser/nope/input", `{"type":"type","text":"x"}`},
		{http.MethodDelete, "/browser/nope", ""},
	} {
		w := doJSON(t, router, tc.method, tc.path, tc.body)
		if w.Code != http.StatusNotFound {
			t.Fatalf("%s %s = %d, want 404: %s", tc.method, tc.path, w.Code, w.Body.String())
		}
	}
}

func TestBrowserHandler_BadBodies(t *testing.T) {
	router, _ := newBrowserRouter(t)
	w := doJSON(t, router, http.MethodPost, "/browser", "")
	if w.Code != http.StatusCreated {
		t.Fatalf("create = %d: %s", w.Code, w.Body.String())
	}
	var created livebrowser.Status
	_ = json.Unmarshal(w.Body.Bytes(), &created)
	for _, tc := range []struct{ path, body string }{
		{"/browser/" + created.ID + "/navigate", `not json`},
		{"/browser/" + created.ID + "/control", `not json`},
		{"/browser/" + created.ID + "/input", `not json`},
	} {
		w := doJSON(t, router, http.MethodPost, tc.path, tc.body)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("%s = %d, want 400: %s", tc.path, w.Code, w.Body.String())
		}
	}
}

func TestBrowserHandler_NetworkCaptureDisabled(t *testing.T) {
	gin.SetMode(gin.TestMode)
	fake := newBrowserFakeCDP(t)
	manager := livebrowser.NewManager(livebrowser.Options{Enabled: true, RemoteURL: fake.server.URL})
	t.Cleanup(manager.Close)
	h := NewBrowserHandler(manager, zap.NewNop())
	router := gin.New()
	router.POST("/browser", h.Create)
	router.POST("/browser/:id/navigate", h.Navigate)
	router.GET("/browser/:id/network", h.Network)

	w := doJSON(t, router, http.MethodPost, "/browser", "")
	if w.Code != http.StatusCreated {
		t.Fatalf("create = %d: %s", w.Code, w.Body.String())
	}
	var created livebrowser.Status
	_ = json.Unmarshal(w.Body.Bytes(), &created)
	w = doJSON(t, router, http.MethodPost, "/browser/"+created.ID+"/navigate", `{"url":"https://example.com/app"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("navigate = %d: %s", w.Code, w.Body.String())
	}
	w = doJSON(t, router, http.MethodGet, "/browser/"+created.ID+"/network", "")
	if w.Code != http.StatusOK {
		t.Fatalf("network = %d: %s", w.Code, w.Body.String())
	}
	var snap livebrowser.NetworkSnapshot
	if err := json.Unmarshal(w.Body.Bytes(), &snap); err != nil {
		t.Fatal(err)
	}
	if snap.Enabled || snap.Reason == "" || snap.Count != 0 || snap.Entries == nil || len(snap.Entries) != 0 {
		t.Fatalf("disabled network snapshot = %+v", snap)
	}
}

func TestBrowserHandler_NetworkExportToTraffic(t *testing.T) {
	gin.SetMode(gin.TestMode)
	fake := newBrowserFakeCDP(t)
	manager := livebrowser.NewManager(livebrowser.Options{Enabled: true, RemoteURL: fake.server.URL, NetworkCapture: true})
	t.Cleanup(manager.Close)

	db, err := database.NewDB(filepath.Join(t.TempDir(), "browser-export.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	store := database.NewTrafficStore(db, 0)

	h := NewBrowserHandler(manager, zap.NewNop())
	h.SetTrafficStore(store)
	h.SetNetworkCaptureToTraffic(true)
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set(security.ContextSessionKey, security.Session{
			UserID: "u1", Scope: database.RBACScopeAll,
			Permissions: map[string]bool{"browser:control": true, "audit:write": true},
		})
		c.Next()
	})
	router.POST("/browser", h.Create)
	router.POST("/browser/:id/navigate", h.Navigate)
	router.POST("/browser/:id/network/export", h.NetworkExport)

	w := doJSON(t, router, http.MethodPost, "/browser", "")
	if w.Code != http.StatusCreated {
		t.Fatalf("create = %d: %s", w.Code, w.Body.String())
	}
	var created livebrowser.Status
	_ = json.Unmarshal(w.Body.Bytes(), &created)
	w = doJSON(t, router, http.MethodPost, "/browser/"+created.ID+"/navigate", `{"url":"https://example.com/app"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("navigate = %d: %s", w.Code, w.Body.String())
	}

	w = doJSON(t, router, http.MethodPost, "/browser/"+created.ID+"/network/export", `{}`)
	if w.Code != http.StatusOK {
		t.Fatalf("export = %d: %s", w.Code, w.Body.String())
	}
	var exported struct {
		Source         string   `json:"source"`
		Ingested       int      `json:"ingested"`
		SkippedPending int      `json:"skipped_pending"`
		Matched        int      `json:"matched"`
		NextSequence   int64    `json:"next_sequence"`
		IDs            []string `json:"ids"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &exported); err != nil {
		t.Fatal(err)
	}
	if exported.Source != livebrowser.TrafficSourceBrowser || exported.Ingested != 1 ||
		exported.SkippedPending != 0 || exported.Matched != 1 || exported.NextSequence != 1 || len(exported.IDs) != 1 {
		t.Fatalf("export response = %+v", exported)
	}

	stored, err := store.List(t.Context(), traffic.Filter{Source: livebrowser.TrafficSourceBrowser})
	if err != nil {
		t.Fatal(err)
	}
	if len(stored) != 1 {
		t.Fatalf("stored browser traffic = %d", len(stored))
	}
	ex := stored[0]
	if ex.Method != "GET" || ex.Status != 200 || strings.Contains(ex.URL, "secret") ||
		!strings.Contains(ex.URL, "token=") || ex.Host != "example.com" || ex.Scheme != "https" {
		t.Fatalf("stored exchange = %+v", ex)
	}
	if len(ex.RequestHeaders) != 0 || len(ex.ResponseHeaders) != 0 || ex.RequestBody != "" || ex.ResponseBody != "" {
		t.Fatalf("stored exchange invented headers/body: %+v", ex)
	}

	// Exporting again after the returned cursor adds no duplicate.
	w = doJSON(t, router, http.MethodPost, "/browser/"+created.ID+"/network/export",
		fmt.Sprintf(`{"since_sequence":%d}`, exported.NextSequence))
	if w.Code != http.StatusOK {
		t.Fatalf("cursor export = %d: %s", w.Code, w.Body.String())
	}
	var again struct {
		Ingested int `json:"ingested"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &again)
	if again.Ingested != 0 {
		t.Fatalf("cursor export ingested %d", again.Ingested)
	}
	stored, _ = store.List(t.Context(), traffic.Filter{Source: livebrowser.TrafficSourceBrowser})
	if len(stored) != 1 {
		t.Fatalf("cursor export duplicated records: %d", len(stored))
	}

	// Pending filters are refused rather than silently exporting nothing.
	w = doJSON(t, router, http.MethodPost, "/browser/"+created.ID+"/network/export", `{"state":"pending"}`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("pending export = %d: %s", w.Code, w.Body.String())
	}

	// Default-off config refuses even though the store is attached.
	h.SetNetworkCaptureToTraffic(false)
	w = doJSON(t, router, http.MethodPost, "/browser/"+created.ID+"/network/export", `{}`)
	if w.Code != http.StatusForbidden {
		t.Fatalf("default-off export = %d: %s", w.Code, w.Body.String())
	}

	// Hosted demo mode refuses the export outright.
	h.SetNetworkCaptureToTraffic(true)
	demoguard.SetGlobal(demoguard.New(demoguard.Config{Enabled: true}))
	defer demoguard.SetGlobal(nil)
	w = doJSON(t, router, http.MethodPost, "/browser/"+created.ID+"/network/export", `{}`)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "demo") {
		t.Fatalf("demo export = %d: %s", w.Code, w.Body.String())
	}
}

func TestBrowserHandler_TrafficExportRequiresAllScopedAuditWrite(t *testing.T) {
	gin.SetMode(gin.TestMode)
	fake := newBrowserFakeCDP(t)
	manager := livebrowser.NewManager(livebrowser.Options{Enabled: true, RemoteURL: fake.server.URL, NetworkCapture: true})
	t.Cleanup(manager.Close)
	db, err := database.NewDB(filepath.Join(t.TempDir(), "browser-export-scope.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	store := database.NewTrafficStore(db, 0)

	h := NewBrowserHandler(manager, zap.NewNop())
	h.SetTrafficStore(store)
	h.SetNetworkCaptureToTraffic(true)
	h.SetAuthCapture(true)
	h.SetAuthSessionFile(writeSavedAuthSession(t, nil))

	mixedSession := security.Session{
		UserID: "u1", Scope: database.RBACScopeAll,
		Permissions:      map[string]bool{"browser:control": true, "audit:write": true},
		PermissionScopes: map[string]string{"browser:control": database.RBACScopeAll, "audit:write": database.RBACScopeAssigned},
	}
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set(security.ContextSessionKey, mixedSession)
		c.Next()
	})
	router.POST("/browser", h.Create)
	router.POST("/browser/auth-capture", h.AuthCapture)
	router.POST("/browser/:id/network/export", h.NetworkExport)

	w := doJSON(t, router, http.MethodPost, "/browser", "")
	if w.Code != http.StatusCreated {
		t.Fatalf("create = %d: %s", w.Code, w.Body.String())
	}
	var created livebrowser.Status
	_ = json.Unmarshal(w.Body.Bytes(), &created)
	w = doJSON(t, router, http.MethodPost, "/browser/"+created.ID+"/network/export", `{}`)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), `"permission":"audit:write"`) {
		t.Fatalf("assigned audit:write export = %d: %s", w.Code, w.Body.String())
	}
	w = doJSON(t, router, http.MethodPost, "/browser/auth-capture", `{"url":"https://example.com/app","export":true}`)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), `"permission":"audit:write"`) {
		t.Fatalf("assigned audit:write auth-capture = %d: %s", w.Code, w.Body.String())
	}
	if len(manager.List()) != 1 {
		t.Fatalf("auth-capture denial should not launch a throwaway session: %+v", manager.List())
	}
	if stored, err := store.List(t.Context(), traffic.Filter{Source: livebrowser.TrafficSourceBrowser}); err != nil || len(stored) != 0 {
		t.Fatalf("denied exports wrote traffic: %d err=%v", len(stored), err)
	}
}

func writeSavedAuthSession(t *testing.T, mutate func(*authsession.Session)) string {
	t.Helper()
	sess := &authsession.Session{
		Version:   authsession.SessionVersion,
		CreatedAt: time.Now().UTC(),
		LoginURL:  "https://app.example.com/login",
		Cookies: []authsession.SavedCookie{
			{Name: "sid", Value: "handler-secret-value", Path: "/app", Secure: true, HTTPOnly: true},
			{Name: "old", Value: "handler-expired-secret", Path: "/", Expires: time.Now().UTC().Add(-time.Hour)},
		},
	}
	if mutate != nil {
		mutate(sess)
	}
	path := filepath.Join(t.TempDir(), "session.json")
	if err := authsession.Save(path, sess); err != nil {
		t.Fatalf("save auth session: %v", err)
	}
	return path
}

func newAuthedBrowserRouter(t *testing.T, h *BrowserHandler, permissions ...string) *gin.Engine {
	t.Helper()
	gin.SetMode(gin.TestMode)
	perm := map[string]bool{}
	for _, p := range permissions {
		perm[p] = true
	}
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set(security.ContextSessionKey, security.Session{
			UserID:      "u1",
			Username:    "operator",
			Permissions: perm,
			Scope:       database.RBACScopeAll,
		})
		c.Next()
	})
	router.POST("/browser", h.Create)
	router.POST("/browser/auth-capture", h.AuthCapture)
	router.POST("/browser/:id/auth", h.AuthSession)
	return router
}

func TestBrowserHandler_AuthCaptureGates(t *testing.T) {
	gin.SetMode(gin.TestMode)
	fake := newBrowserFakeCDP(t)
	manager := livebrowser.NewManager(livebrowser.Options{Enabled: true, RemoteURL: fake.server.URL, NetworkCapture: true})
	t.Cleanup(manager.Close)

	h := NewBrowserHandler(manager, zap.NewNop())
	router := newAuthedBrowserRouter(t, h, "browser:control", "browser:read")
	sessionPath := writeSavedAuthSession(t, nil)

	// Auth capture is off by default.
	w := doJSON(t, router, http.MethodPost, "/browser/auth-capture", `{"url":"https://example.com/app"}`)
	if w.Code != http.StatusForbidden {
		t.Fatalf("disabled auth capture = %d, want 403: %s", w.Code, w.Body.String())
	}
	w = doJSON(t, router, http.MethodPost, "/browser/auth-capture", `{"url":"https://example.com/app","session_file":"`+sessionPath+`"}`)
	if w.Code != http.StatusForbidden {
		t.Fatalf("disabled auth capture with body path = %d, want 403: %s", w.Code, w.Body.String())
	}

	// Injecting into an existing session uses the same disabled gate.
	w = doJSON(t, router, http.MethodPost, "/browser/missing/auth", `{}`)
	if w.Code != http.StatusForbidden {
		t.Fatalf("disabled session auth = %d, want 403: %s", w.Code, w.Body.String())
	}

	// Enabled without a configured session file refuses instead of accepting a
	// request path.
	h.SetAuthCapture(true)
	w = doJSON(t, router, http.MethodPost, "/browser/auth-capture", `{"url":"https://example.com/app","session_file":"`+sessionPath+`"}`)
	if w.Code != http.StatusForbidden {
		t.Fatalf("missing configured session file = %d, want 403: %s", w.Code, w.Body.String())
	}

	// Every request-controlled session_file path is ignored; only the
	// configured path is read.
	missing := filepath.Join(t.TempDir(), "missing.json")
	h.SetAuthSessionFile(missing)
	w = doJSON(t, router, http.MethodPost, "/browser/auth-capture", `{"url":"https://example.com/app","session_file":"`+sessionPath+`"}`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("unreadable saved session = %d, want 400: %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), sessionPath) || strings.Contains(w.Body.String(), "handler-secret-value") {
		t.Fatalf("error leaked secret or request path: %s", w.Body.String())
	}
	if len(manager.List()) != 0 {
		t.Fatalf("gated request launched a session: %+v", manager.List())
	}

	// An unknown session id is a 404 once the feature gates pass.
	w = doJSON(t, router, http.MethodPost, "/browser/missing/auth", `{}`)
	if w.Code != http.StatusNotFound {
		t.Fatalf("unknown session auth = %d, want 404: %s", w.Code, w.Body.String())
	}

	// Demo mode refuses before anything else, even when configured.
	h.SetAuthSessionFile(sessionPath)
	previous := demoguard.Global()
	demoguard.SetGlobal(demoguard.New(demoguard.Config{Enabled: true}))
	t.Cleanup(func() { demoguard.SetGlobal(previous) })
	w = doJSON(t, router, http.MethodPost, "/browser/auth-capture", `{"url":"https://example.com/app"}`)
	if w.Code != http.StatusForbidden {
		t.Fatalf("demo auth capture = %d, want 403: %s", w.Code, w.Body.String())
	}
	var demoBody struct {
		Demo bool `json:"demo"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &demoBody)
	if !demoBody.Demo {
		t.Fatalf("demo response missing demo:true: %s", w.Body.String())
	}
	w = doJSON(t, router, http.MethodPost, "/browser/missing/auth", `{}`)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), `"demo":true`) {
		t.Fatalf("demo session auth = %d: %s", w.Code, w.Body.String())
	}
}

func TestBrowserHandler_AuthCaptureOneShot(t *testing.T) {
	gin.SetMode(gin.TestMode)
	fake := newBrowserFakeCDP(t)
	manager := livebrowser.NewManager(livebrowser.Options{Enabled: true, RemoteURL: fake.server.URL, NetworkCapture: true})
	t.Cleanup(manager.Close)
	sessionPath := writeSavedAuthSession(t, nil)

	h := NewBrowserHandler(manager, zap.NewNop())
	h.SetAuthCapture(true)
	h.SetAuthSessionFile(sessionPath)
	router := newAuthedBrowserRouter(t, h, "browser:control", "browser:read")

	// A request-supplied session_file is ignored and an extra body field is
	// harmless; only the configured session is loaded.
	w := doJSON(t, router, http.MethodPost, "/browser/auth-capture",
		`{"url":"https://example.com/app","conversation_id":"conv-auth","session_file":"/tmp/attacker-session.json"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("auth capture = %d: %s", w.Code, w.Body.String())
	}
	var result livebrowser.AuthCaptureResult
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if !result.SessionClosed || result.SessionID == "" || !result.Status.Closed {
		t.Fatalf("capture result = %+v", result)
	}
	if result.Auth == nil || result.Auth.Injected != 1 || result.Auth.SkippedExpired != 1 ||
		result.Auth.LoginHost != "app.example.com" || len(result.Auth.Cookies) != 1 {
		t.Fatalf("auth summary = %+v", result.Auth)
	}
	if result.Auth.Cookies[0].Name != "sid" || !result.Auth.Cookies[0].HostOnly || result.Auth.Cookies[0].Domain != "app.example.com" {
		t.Fatalf("auth cookies = %+v", result.Auth.Cookies)
	}
	if result.Page.URL != "https://example.com/app" {
		t.Fatalf("page = %+v", result.Page)
	}
	if result.Network == nil || result.Network.Count != 1 || result.Export != nil {
		t.Fatalf("network/export = %+v / %+v", result.Network, result.Export)
	}
	if strings.Contains(w.Body.String(), "handler-secret-value") || strings.Contains(w.Body.String(), "handler-expired-secret") {
		t.Fatalf("capture response leaked cookie value: %s", w.Body.String())
	}
	if len(manager.List()) != 0 {
		t.Fatalf("one-shot capture left session open: %+v", manager.List())
	}
	fake.mu.Lock()
	sent := append([]map[string]interface{}(nil), fake.setCookies...)
	fake.mu.Unlock()
	if len(sent) != 1 {
		t.Fatalf("Network.setCookies payload = %#v", sent)
	}
	if sent[0]["name"] != "sid" || sent[0]["value"] != "handler-secret-value" || sent[0]["url"] != "https://app.example.com/" {
		t.Fatalf("sent cookie = %#v", sent[0])
	}
	if _, hasDomain := sent[0]["domain"]; hasDomain {
		t.Fatalf("host-only cookie sent domain: %#v", sent[0])
	}

	// Refused navigation targets never reach the browser and leave no session.
	fake.mu.Lock()
	beforeNavigate := 0
	for _, call := range fake.calls {
		if call == "Page.navigate" {
			beforeNavigate++
		}
	}
	fake.mu.Unlock()
	w = doJSON(t, router, http.MethodPost, "/browser/auth-capture", `{"url":"http://169.254.169.254/latest/meta-data/"}`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("refused auth capture target = %d: %s", w.Code, w.Body.String())
	}
	fake.mu.Lock()
	afterNavigate := 0
	for _, call := range fake.calls {
		if call == "Page.navigate" {
			afterNavigate++
		}
	}
	fake.mu.Unlock()
	if afterNavigate != beforeNavigate {
		t.Fatal("refused target reached Page.navigate")
	}
	if len(manager.List()) != 0 {
		t.Fatalf("refused target left session open: %+v", manager.List())
	}

	// A DevTools cookie failure is an upstream error and still cleans up.
	fake.mu.Lock()
	fake.failSetCookies = true
	fake.mu.Unlock()
	w = doJSON(t, router, http.MethodPost, "/browser/auth-capture", `{"url":"https://example.com/app"}`)
	if w.Code != http.StatusBadGateway {
		t.Fatalf("cookie injection failure = %d: %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "handler-secret-value") {
		t.Fatalf("upstream error leaked cookie value: %s", w.Body.String())
	}
	if len(manager.List()) != 0 {
		t.Fatalf("failed capture left session open: %+v", manager.List())
	}
}

func TestBrowserHandler_AuthCaptureInvalidSession(t *testing.T) {
	gin.SetMode(gin.TestMode)
	fake := newBrowserFakeCDP(t)
	manager := livebrowser.NewManager(livebrowser.Options{Enabled: true, RemoteURL: fake.server.URL})
	t.Cleanup(manager.Close)

	cases := map[string]func(*authsession.Session){
		"expired": func(s *authsession.Session) {
			s.Cookies = []authsession.SavedCookie{{Name: "sid", Value: "invalid-secret", Expires: time.Now().UTC().Add(-time.Hour)}}
		},
		"out of scope domain": func(s *authsession.Session) {
			s.Cookies = []authsession.SavedCookie{{Name: "sid", Value: "invalid-secret", Domain: "evil.com"}}
		},
		"empty cookies": func(s *authsession.Session) {
			s.Cookies = nil
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			sessionPath := writeSavedAuthSession(t, mutate)
			h := NewBrowserHandler(manager, zap.NewNop())
			h.SetAuthCapture(true)
			h.SetAuthSessionFile(sessionPath)
			router := newAuthedBrowserRouter(t, h, "browser:control")
			w := doJSON(t, router, http.MethodPost, "/browser/auth-capture", `{"url":"https://example.com/app"}`)
			if w.Code != http.StatusBadRequest {
				t.Fatalf("invalid session = %d, want 400: %s", w.Code, w.Body.String())
			}
			if strings.Contains(w.Body.String(), "invalid-secret") {
				t.Fatalf("error leaked cookie value: %s", w.Body.String())
			}
			if len(manager.List()) != 0 {
				t.Fatalf("invalid session launched a browser: %+v", manager.List())
			}
		})
	}
}

func TestBrowserHandler_AuthCaptureExportPermissionsAndMetadataOnly(t *testing.T) {
	gin.SetMode(gin.TestMode)
	fake := newBrowserFakeCDP(t)
	manager := livebrowser.NewManager(livebrowser.Options{Enabled: true, RemoteURL: fake.server.URL, NetworkCapture: true})
	t.Cleanup(manager.Close)
	db, err := database.NewDB(filepath.Join(t.TempDir(), "auth-capture-export.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	store := database.NewTrafficStore(db, 0)
	sessionPath := writeSavedAuthSession(t, nil)

	// browser:control alone may capture but not export.
	h := NewBrowserHandler(manager, zap.NewNop())
	h.SetAuthCapture(true)
	h.SetAuthSessionFile(sessionPath)
	h.SetTrafficStore(store)
	h.SetNetworkCaptureToTraffic(true)
	noAudit := newAuthedBrowserRouter(t, h, "browser:control")
	w := doJSON(t, noAudit, http.MethodPost, "/browser/auth-capture", `{"url":"https://example.com/app","export":true}`)
	if w.Code != http.StatusForbidden {
		t.Fatalf("export without audit:write = %d, want 403: %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), `"permission":"audit:write"`) == false {
		t.Fatalf("export denial did not name audit:write: %s", w.Body.String())
	}
	if len(manager.List()) != 0 {
		t.Fatalf("denied export launched a session: %+v", manager.List())
	}

	withAudit := newAuthedBrowserRouter(t, h, "browser:control", "audit:write")

	// Export flag off refuses even with permission.
	h.SetNetworkCaptureToTraffic(false)
	w = doJSON(t, withAudit, http.MethodPost, "/browser/auth-capture", `{"url":"https://example.com/app","export":true}`)
	if w.Code != http.StatusForbidden {
		t.Fatalf("export flag off = %d, want 403: %s", w.Code, w.Body.String())
	}

	// Network capture off refuses export as well, even when the export flag is
	// on and the caller has the permission.
	quietManager := livebrowser.NewManager(livebrowser.Options{Enabled: true, RemoteURL: fake.server.URL})
	t.Cleanup(quietManager.Close)
	quietHandler := NewBrowserHandler(quietManager, zap.NewNop())
	quietHandler.SetAuthCapture(true)
	quietHandler.SetAuthSessionFile(sessionPath)
	quietHandler.SetTrafficStore(store)
	quietHandler.SetNetworkCaptureToTraffic(true)
	quietRouter := newAuthedBrowserRouter(t, quietHandler, "browser:control", "audit:write")
	w = doJSON(t, quietRouter, http.MethodPost, "/browser/auth-capture", `{"url":"https://example.com/app","export":true}`)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "network capture is disabled") {
		t.Fatalf("export with network capture off = %d: %s", w.Code, w.Body.String())
	}
	if len(quietManager.List()) != 0 {
		t.Fatalf("refused export launched a session: %+v", quietManager.List())
	}

	// Export success writes metadata-only, redacted exchanges.
	h.SetNetworkCaptureToTraffic(true)
	w = doJSON(t, withAudit, http.MethodPost, "/browser/auth-capture", `{"url":"https://example.com/app","export":true}`)
	if w.Code != http.StatusOK {
		t.Fatalf("export capture = %d: %s", w.Code, w.Body.String())
	}
	var result livebrowser.AuthCaptureResult
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.Export == nil || result.Export.Ingested != 1 || result.Export.Source != livebrowser.TrafficSourceBrowser {
		t.Fatalf("export result = %+v", result.Export)
	}
	if strings.Contains(w.Body.String(), "handler-secret-value") {
		t.Fatalf("export response leaked cookie value: %s", w.Body.String())
	}
	if len(manager.List()) != 0 {
		t.Fatalf("export capture left session open: %+v", manager.List())
	}
	stored, err := store.List(t.Context(), traffic.Filter{Source: livebrowser.TrafficSourceBrowser})
	if err != nil || len(stored) != 1 {
		t.Fatalf("stored browser traffic = %d err=%v", len(stored), err)
	}
	ex := stored[0]
	if ex.Status != 200 || strings.Contains(ex.URL, "secret") || !strings.Contains(ex.URL, "token=") ||
		ex.Host != "example.com" || len(ex.RequestHeaders) != 0 || len(ex.ResponseHeaders) != 0 ||
		ex.RequestBody != "" || ex.ResponseBody != "" {
		t.Fatalf("stored exchange = %+v", ex)
	}
}

func TestBrowserHandler_AuthSessionInjectsIntoExistingSession(t *testing.T) {
	gin.SetMode(gin.TestMode)
	fake := newBrowserFakeCDP(t)
	manager := livebrowser.NewManager(livebrowser.Options{Enabled: true, RemoteURL: fake.server.URL})
	t.Cleanup(manager.Close)
	sessionPath := writeSavedAuthSession(t, func(s *authsession.Session) {
		s.Cookies = []authsession.SavedCookie{
			{Name: "sid", Value: "existing-secret-value", Path: "/app", Secure: true, HTTPOnly: true},
			{Name: "pref", Value: "domain-cookie-value", Domain: ".example.com", Path: "/", Expires: time.Now().UTC().Add(time.Hour)},
		}
	})

	h := NewBrowserHandler(manager, zap.NewNop())
	h.SetAuthCapture(true)
	h.SetAuthSessionFile(sessionPath)
	router := newAuthedBrowserRouter(t, h, "browser:control")

	w := doJSON(t, router, http.MethodPost, "/browser", `{}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("create = %d: %s", w.Code, w.Body.String())
	}
	var created livebrowser.Status
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}

	w = doJSON(t, router, http.MethodPost, "/browser/"+created.ID+"/auth", `{"session_file":"/tmp/attacker.json"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("session auth = %d: %s", w.Code, w.Body.String())
	}
	var injected livebrowser.AuthInjectionResult
	if err := json.Unmarshal(w.Body.Bytes(), &injected); err != nil {
		t.Fatal(err)
	}
	if injected.SessionID != created.ID || injected.LoginHost != "app.example.com" || injected.Injected != 2 || len(injected.Cookies) != 2 {
		t.Fatalf("injection result = %+v", injected)
	}
	if strings.Contains(w.Body.String(), "existing-secret-value") || strings.Contains(w.Body.String(), "domain-cookie-value") {
		t.Fatalf("session auth response leaked cookie value: %s", w.Body.String())
	}
	if len(manager.List()) != 1 {
		t.Fatalf("existing session was closed by injection: %+v", manager.List())
	}
	fake.mu.Lock()
	sent := append([]map[string]interface{}(nil), fake.setCookies...)
	fake.mu.Unlock()
	if len(sent) != 2 {
		t.Fatalf("Network.setCookies payload = %#v", sent)
	}
	byName := map[string]map[string]interface{}{}
	for _, c := range sent {
		name, _ := c["name"].(string)
		byName[name] = c
	}
	if byName["sid"]["url"] != "https://app.example.com/" || byName["sid"]["value"] != "existing-secret-value" {
		t.Fatalf("host-only cookie = %#v", byName["sid"])
	}
	if _, hasDomain := byName["sid"]["domain"]; hasDomain {
		t.Fatalf("host-only cookie sent domain: %#v", byName["sid"])
	}
	if byName["pref"]["domain"] != ".example.com" || byName["pref"]["value"] != "domain-cookie-value" {
		t.Fatalf("domain cookie = %#v", byName["pref"])
	}

	// An out-of-scope session fails closed before reaching the browser and
	// does not disturb the existing session.
	badPath := writeSavedAuthSession(t, func(s *authsession.Session) {
		s.Cookies = []authsession.SavedCookie{{Name: "sid", Value: "bad-secret", Domain: "evil.com"}}
	})
	h.SetAuthSessionFile(badPath)
	fake.mu.Lock()
	fake.setCookies = nil
	fake.mu.Unlock()
	w = doJSON(t, router, http.MethodPost, "/browser/"+created.ID+"/auth", `{}`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("out-of-scope injection = %d: %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "bad-secret") {
		t.Fatalf("error leaked cookie value: %s", w.Body.String())
	}
	fake.mu.Lock()
	afterBad := len(fake.setCookies)
	fake.mu.Unlock()
	if afterBad != 0 {
		t.Fatalf("out-of-scope session reached Network.setCookies: %d", afterBad)
	}
	if len(manager.List()) != 1 {
		t.Fatalf("failed injection closed existing session: %+v", manager.List())
	}

	// Upstream DevTools failure is reported as a bad gateway without leaking
	// cookie values.
	h.SetAuthSessionFile(sessionPath)
	fake.mu.Lock()
	fake.failSetCookies = true
	fake.mu.Unlock()
	w = doJSON(t, router, http.MethodPost, "/browser/"+created.ID+"/auth", `{}`)
	if w.Code != http.StatusBadGateway {
		t.Fatalf("upstream injection failure = %d: %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "existing-secret-value") {
		t.Fatalf("upstream error leaked cookie value: %s", w.Body.String())
	}
}
