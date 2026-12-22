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

	"kestrel/internal/database"
	"kestrel/internal/demoguard"
	"kestrel/internal/livebrowser"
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

	mu      sync.Mutex
	pageURL string
	calls   []string
}

func newBrowserFakeCDP(t *testing.T) *browserFakeCDP {
	t.Helper()
	f := &browserFakeCDP{
		upgrader: websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }},
		pageURL:  "about:blank",
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/json/version", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"Browser": "FakeChrome/2.0"})
	})
	mux.HandleFunc("/json/list", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode([]map[string]string{{
			"type": "page", "url": "about:blank",
			"webSocketDebuggerUrl": "ws://" + r.Host + "/devtools/page/1",
		}})
	})
	mux.HandleFunc("/devtools/page/1", f.serve)
	f.server = httptest.NewServer(mux)
	t.Cleanup(f.server.Close)
	return f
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
		f.mu.Unlock()

		result := map[string]interface{}{}
		var events []map[string]interface{}
		switch msg.Method {
		case "Page.navigate":
			var p struct {
				URL string `json:"url"`
			}
			_ = json.Unmarshal(msg.Params, &p)
			f.mu.Lock()
			f.pageURL = p.URL
			f.mu.Unlock()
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
