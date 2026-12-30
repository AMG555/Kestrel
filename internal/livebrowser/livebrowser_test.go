package livebrowser

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestCheckNavigation_RejectsUnsafeTargets(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name string
		url  string
		priv bool
		want string
	}{
		{name: "empty", url: "", want: "url is empty"},
		{name: "no scheme", url: "example.com/x", want: "not http or https"},
		{name: "file", url: "file:///etc/passwd", want: "not http or https"},
		{name: "javascript", url: "javascript:alert(1)", want: "not http or https"},
		{name: "metadata literal", url: "http://169.254.169.254/latest/meta-data/", want: "cloud metadata"},
		{name: "loopback", url: "http://127.0.0.1:8080/", want: "private address"},
		{name: "private", url: "http://10.1.2.3/", want: "private address"},
		{name: "link local", url: "http://[fe80::1]/", want: "private address"},
		{name: "unspecified", url: "http://0.0.0.0/", want: "private address"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := CheckNavigation(ctx, tc.url, tc.priv)
			if err == nil {
				t.Fatalf("expected %q to be refused", tc.url)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not mention %q", err, tc.want)
			}
		})
	}
}

func TestCheckNavigation_AllowsPublicAndExplicitPrivate(t *testing.T) {
	ctx := context.Background()
	u, err := CheckNavigation(ctx, "https://example.com/path?q=1", false)
	if err != nil {
		t.Fatalf("public https target refused: %v", err)
	}
	if u.Host != "example.com" {
		t.Fatalf("host = %q", u.Host)
	}
	if _, err := CheckNavigation(ctx, "http://127.0.0.1:8080/lab", true); err != nil {
		t.Fatalf("private target refused with allow_private: %v", err)
	}
	// allow_private never unlocks the cloud control plane.
	if _, err := CheckNavigation(ctx, "http://169.254.169.254/", true); err == nil {
		t.Fatal("metadata endpoint allowed with allow_private")
	}
}

func TestNewManager_DisabledAndUnavailable(t *testing.T) {
	m := NewManager(Options{})
	if m.Available() {
		t.Fatal("disabled manager reports available")
	}
	if _, err := m.Create(context.Background(), ""); err != ErrUnavailable {
		t.Fatalf("Create err = %v, want ErrUnavailable", err)
	}
	if got := m.UnavailableReason(); !strings.Contains(got, "disabled") {
		t.Fatalf("reason = %q", got)
	}
	m.Close()

	// Enabled with no binary and no remote endpoint is unavailable, not broken.
	noBinary := NewManager(Options{Enabled: true, Binary: "/nonexistent/browser"})
	defer noBinary.Close()
	if noBinary.Available() {
		t.Fatal("manager without a browser reports available")
	}
	if _, err := noBinary.Create(context.Background(), ""); err != ErrUnavailable {
		t.Fatalf("Create err = %v, want ErrUnavailable", err)
	}
	if got := noBinary.UnavailableReason(); !strings.Contains(got, "no browser binary") {
		t.Fatalf("reason = %q", got)
	}
}

// fakeCDP is a minimal DevTools endpoint: /json/version, /json/list and a page
// WebSocket that answers the handful of commands a session issues.
type fakeCDP struct {
	server   *httptest.Server
	upgrader websocket.Upgrader

	mu                    sync.Mutex
	calls                 []string
	browserCalls          []string
	closedTargets         []string
	resumedSessions       []string
	pageURL               string
	title                 string
	shotJPEG              []byte
	missingEl             bool
	lastMouseX            int
	lastMouseY            int
	stallNavigate         bool
	stallEvaluate         bool
	failSetCookies        bool
	failAutoAttach        bool
	emitNetworkOnNavigate bool
	setCookies            []map[string]interface{}
	fetchOutcomes         map[string]string
	fetchCh               chan struct{}
	guardCh               chan struct{}
	closed                chan struct{}

	writeMu      sync.Mutex
	conns        []*websocket.Conn
	browserConns []*websocket.Conn
}

func newFakeCDP(t *testing.T) *fakeCDP {
	t.Helper()
	f := &fakeCDP{
		upgrader:      websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }},
		pageURL:       "https://example.com/",
		title:         "Example",
		shotJPEG:      []byte("not-really-a-jpeg"),
		fetchOutcomes: map[string]string{},
		fetchCh:       make(chan struct{}, 64),
		guardCh:       make(chan struct{}, 64),
		closed:        make(chan struct{}),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/json/version", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"Browser":              "FakeChrome/1.0",
			"webSocketDebuggerUrl": "ws://" + r.Host + "/devtools/browser/1",
		})
	})
	mux.HandleFunc("/json/list", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode([]map[string]string{{
			"id": "page-1", "type": "page", "url": "about:blank", "title": "about:blank",
			"webSocketDebuggerUrl": "ws://" + r.Host + "/devtools/page/1",
		}})
	})
	mux.HandleFunc("/devtools/page/1", f.servePage)
	mux.HandleFunc("/devtools/browser/1", f.serveBrowser)
	f.server = httptest.NewServer(mux)
	return f
}

func (f *fakeCDP) servePage(w http.ResponseWriter, r *http.Request) {
	conn, err := f.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	f.mu.Lock()
	f.conns = append(f.conns, conn)
	f.mu.Unlock()
	defer func() {
		f.mu.Lock()
		for i, c := range f.conns {
			if c == conn {
				f.conns = append(f.conns[:i], f.conns[i+1:]...)
				break
			}
		}
		f.mu.Unlock()
		_ = conn.Close()
	}()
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
		stallNavigate, stallEvaluate := f.stallNavigate, f.stallEvaluate
		f.mu.Unlock()
		switch msg.Method {
		case "Fetch.continueRequest":
			var p struct {
				RequestID string `json:"requestId"`
			}
			_ = json.Unmarshal(msg.Params, &p)
			f.recordFetchOutcome(p.RequestID, "continue")
		case "Fetch.failRequest":
			var p struct {
				RequestID   string `json:"requestId"`
				ErrorReason string `json:"errorReason"`
			}
			_ = json.Unmarshal(msg.Params, &p)
			f.recordFetchOutcome(p.RequestID, "fail:"+p.ErrorReason)
		}
		if msg.Method == "Page.navigate" && stallNavigate {
			continue
		}
		if msg.Method == "Runtime.evaluate" && stallEvaluate {
			continue
		}

		f.mu.Lock()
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
				_ = f.write(conn, map[string]interface{}{
					"id": msg.ID, "error": map[string]interface{}{"code": -32000, "message": "set cookies failed"},
				})
				continue
			}
		}

		result := map[string]interface{}{}
		switch msg.Method {
		case "Page.navigate":
			var p struct {
				URL string `json:"url"`
			}
			_ = json.Unmarshal(msg.Params, &p)
			f.mu.Lock()
			f.pageURL = p.URL
			emitNetwork := f.emitNetworkOnNavigate
			f.mu.Unlock()
			result = map[string]interface{}{"frameId": "F1"}
			if emitNetwork {
				f.emit("Network.requestWillBeSent", map[string]interface{}{
					"requestId": "r1", "type": "XHR",
					"request": map[string]interface{}{"url": "https://example.com/api/items?token=secret", "method": "GET"},
				})
				f.emit("Network.responseReceived", map[string]interface{}{
					"requestId": "r1",
					"response":  map[string]interface{}{"status": 200, "mimeType": "application/json"},
				})
				f.emit("Network.loadingFinished", map[string]interface{}{"requestId": "r1"})
			}
		case "Target.getTargetInfo":
			result = map[string]interface{}{"targetInfo": map[string]interface{}{
				"targetId": "page-1", "type": "page", "url": "about:blank",
			}}
		case "Runtime.evaluate":
			var out string
			var p struct {
				Expression string `json:"expression"`
			}
			_ = json.Unmarshal(msg.Params, &p)
			f.mu.Lock()
			page := fmt.Sprintf(`{"url":%q,"title":%q,"text":"body text","elements":[{"tag":"input","type":"text","text":"name","x":40,"y":80,"width":120,"height":24}]}`, f.pageURL, f.title)
			missing := f.missingEl
			f.mu.Unlock()
			switch {
			case strings.Contains(p.Expression, "readyState"):
				out = "complete"
			case strings.Contains(p.Expression, "scrollIntoView"):
				if missing {
					out = "null"
				} else {
					out = `{"x":321,"y":123}`
				}
			default:
				out = page
			}
			result = map[string]interface{}{"result": map[string]interface{}{"value": out}}
		case "Input.dispatchMouseEvent":
			var p struct {
				Type string `json:"type"`
				X    int    `json:"x"`
				Y    int    `json:"y"`
			}
			_ = json.Unmarshal(msg.Params, &p)
			if p.Type == "mousePressed" {
				f.mu.Lock()
				f.lastMouseX, f.lastMouseY = p.X, p.Y
				f.mu.Unlock()
			}
		case "Page.captureScreenshot":
			result = map[string]interface{}{"data": base64.StdEncoding.EncodeToString(f.shotJPEG)}
		}
		resp := map[string]interface{}{"id": msg.ID, "result": result}
		if err := f.write(conn, resp); err != nil {
			return
		}
	}
}

func (f *fakeCDP) serveBrowser(w http.ResponseWriter, r *http.Request) {
	conn, err := f.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	f.mu.Lock()
	f.browserConns = append(f.browserConns, conn)
	f.mu.Unlock()
	defer func() {
		f.mu.Lock()
		for i, c := range f.browserConns {
			if c == conn {
				f.browserConns = append(f.browserConns[:i], f.browserConns[i+1:]...)
				break
			}
		}
		f.mu.Unlock()
		_ = conn.Close()
	}()
	for {
		var msg struct {
			ID        int64           `json:"id"`
			SessionID string          `json:"sessionId"`
			Method    string          `json:"method"`
			Params    json.RawMessage `json:"params"`
		}
		if err := conn.ReadJSON(&msg); err != nil {
			return
		}
		f.mu.Lock()
		f.browserCalls = append(f.browserCalls, msg.Method)
		failAutoAttach := f.failAutoAttach
		f.mu.Unlock()
		result := map[string]interface{}{}
		switch msg.Method {
		case "Target.setAutoAttach":
			if failAutoAttach {
				_ = f.write(conn, map[string]interface{}{
					"id": msg.ID, "error": map[string]interface{}{"code": -32000, "message": "autoattach refused"},
				})
				continue
			}
		case "Target.closeTarget":
			var p struct {
				TargetID string `json:"targetId"`
			}
			_ = json.Unmarshal(msg.Params, &p)
			f.mu.Lock()
			f.closedTargets = append(f.closedTargets, p.TargetID)
			f.mu.Unlock()
			f.notifyGuard()
			result = map[string]interface{}{"success": true}
		case "Runtime.runIfWaitingForDebugger":
			f.mu.Lock()
			f.resumedSessions = append(f.resumedSessions, msg.SessionID)
			f.mu.Unlock()
			f.notifyGuard()
		}
		if err := f.write(conn, map[string]interface{}{"id": msg.ID, "result": result}); err != nil {
			return
		}
	}
}

func (f *fakeCDP) emitBrowser(method string, params interface{}) {
	f.mu.Lock()
	conns := append([]*websocket.Conn(nil), f.browserConns...)
	f.mu.Unlock()
	msg := map[string]interface{}{"method": method, "params": params}
	for _, conn := range conns {
		_ = f.write(conn, msg)
	}
}

func (f *fakeCDP) notifyGuard() {
	select {
	case f.guardCh <- struct{}{}:
	default:
	}
}

func (f *fakeCDP) sawBrowserCall(method string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, m := range f.browserCalls {
		if m == method {
			return true
		}
	}
	return false
}

func (f *fakeCDP) waitClosedTarget(t *testing.T, targetID string) {
	t.Helper()
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	for {
		f.mu.Lock()
		for _, id := range f.closedTargets {
			if id == targetID {
				f.mu.Unlock()
				return
			}
		}
		f.mu.Unlock()
		select {
		case <-f.guardCh:
		case <-deadline.C:
			t.Fatalf("timed out waiting for Target.closeTarget(%s)", targetID)
		}
	}
}

func (f *fakeCDP) waitResumedSession(t *testing.T, sessionID string) {
	t.Helper()
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	for {
		f.mu.Lock()
		for _, id := range f.resumedSessions {
			if id == sessionID {
				f.mu.Unlock()
				return
			}
		}
		f.mu.Unlock()
		select {
		case <-f.guardCh:
		case <-deadline.C:
			t.Fatalf("timed out waiting for Runtime.runIfWaitingForDebugger(%s)", sessionID)
		}
	}
}

func (f *fakeCDP) targetClosed(targetID string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, id := range f.closedTargets {
		if id == targetID {
			return true
		}
	}
	return false
}

// write serializes frames on one connection so the server loop and a test
// emitting protocol events never interleave on the same websocket.
func (f *fakeCDP) write(conn *websocket.Conn, v interface{}) error {
	f.writeMu.Lock()
	defer f.writeMu.Unlock()
	return conn.WriteJSON(v)
}

// emit sends one DevTools event to every connected page socket.
func (f *fakeCDP) emit(method string, params interface{}) {
	f.mu.Lock()
	conns := append([]*websocket.Conn(nil), f.conns...)
	f.mu.Unlock()
	msg := map[string]interface{}{"method": method, "params": params}
	for _, conn := range conns {
		_ = f.write(conn, msg)
	}
}

func (f *fakeCDP) sawCall(method string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, m := range f.calls {
		if m == method {
			return true
		}
	}
	return false
}

func (f *fakeCDP) recordFetchOutcome(requestID, outcome string) {
	if requestID == "" {
		return
	}
	f.mu.Lock()
	if f.fetchOutcomes == nil {
		f.fetchOutcomes = map[string]string{}
	}
	f.fetchOutcomes[requestID] = outcome
	f.mu.Unlock()
	select {
	case f.fetchCh <- struct{}{}:
	default:
	}
}

func (f *fakeCDP) emitFetchPaused(requestID, rawURL, resourceType string) {
	f.emit("Fetch.requestPaused", map[string]interface{}{
		"requestId":    requestID,
		"resourceType": resourceType,
		"request":      map[string]interface{}{"url": rawURL},
	})
}

func (f *fakeCDP) waitFetchOutcome(t *testing.T, requestID string) string {
	t.Helper()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	for {
		f.mu.Lock()
		outcome, ok := f.fetchOutcomes[requestID]
		calls := append([]string(nil), f.calls...)
		f.mu.Unlock()
		if ok {
			return outcome
		}
		select {
		case <-f.fetchCh:
		case <-timer.C:
			t.Fatalf("timed out waiting for Fetch outcome for %s (calls: %v)", requestID, calls)
			return ""
		}
	}
}

func (f *fakeCDP) Close() {
	select {
	case <-f.closed:
	default:
		close(f.closed)
	}
	f.server.Close()
}

func newFakeManager(t *testing.T, opts Options) (*Manager, *fakeCDP) {
	t.Helper()
	fake := newFakeCDP(t)
	opts.Enabled = true
	opts.RemoteURL = fake.server.URL
	m := NewManager(opts)
	t.Cleanup(func() {
		m.Close()
		fake.Close()
	})
	return m, fake
}

func TestManager_CreateNavigateSnapshotScreenshot(t *testing.T) {
	m, fake := newFakeManager(t, Options{IdleTimeout: time.Minute})
	if !m.Available() {
		t.Fatalf("manager unavailable: %s", m.UnavailableReason())
	}
	ctx := context.Background()
	s, err := m.Create(ctx, "conv-1")
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if got := s.Status(); got.ConversationID != "conv-1" || got.Controller != ControllerAgent || got.Version != "FakeChrome/1.0" ||
		got.ViewportWidth != DefaultWidth || got.ViewportHeight != DefaultHeight {
		t.Fatalf("initial status = %+v", got)
	}
	if !fake.sawCall("Page.enable") {
		t.Fatal("session never enabled the page domain")
	}

	st, err := s.Navigate(ctx, "https://example.com/next")
	if err != nil {
		t.Fatalf("navigate: %v", err)
	}
	if st.URL != "https://example.com/next" || st.Title != "Example" {
		t.Fatalf("status after navigate = %+v", st)
	}

	page, err := s.Snapshot(ctx)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	if page.URL != "https://example.com/next" || page.Title != "Example" || page.Text != "body text" {
		t.Fatalf("snapshot = %q %q %q", page.URL, page.Title, page.Text)
	}
	if len(page.Elements) != 1 || page.Elements[0].Tag != "input" || page.Elements[0].X != 40 || page.Elements[0].Y != 80 ||
		page.Elements[0].Width != 120 || page.Elements[0].Height != 24 {
		t.Fatalf("snapshot elements = %+v", page.Elements)
	}

	frame, _, err := s.Screenshot(ctx)
	if err != nil {
		t.Fatalf("screenshot: %v", err)
	}
	if string(frame) != "not-really-a-jpeg" {
		t.Fatalf("frame = %q", frame)
	}
	// A second capture inside the cache window reuses the first.
	before := len(fake.calls)
	if _, _, err := s.Screenshot(ctx); err != nil {
		t.Fatalf("second screenshot: %v", err)
	}
	if len(fake.calls) != before {
		t.Fatal("screenshot cache did not reuse the captured frame")
	}

	if listed := m.List(); len(listed) != 1 || listed[0].ID != s.ID {
		t.Fatalf("list = %+v", listed)
	}
	if !m.CloseSession(s.ID) {
		t.Fatal("close session returned false")
	}
	if _, ok := m.Get(s.ID); ok {
		t.Fatal("closed session still registered")
	}
}

func TestSession_ControlLeaseIsExclusive(t *testing.T) {
	m, _ := newFakeManager(t, Options{})
	ctx := context.Background()
	s, err := m.Create(ctx, "")
	if err != nil {
		t.Fatalf("create: %v", err)
	}

	if err := s.Act(ctx, ControllerAgent, InputEvent{Type: "click", X: 1, Y: 2}); err != nil {
		t.Fatalf("agent click while agent holds control: %v", err)
	}
	if _, err := s.TakeOver(ControllerOperator); err != nil {
		t.Fatalf("operator take-over: %v", err)
	}
	if err := s.Act(ctx, ControllerAgent, InputEvent{Type: "type", Text: "hi"}); err == nil || !strings.Contains(err.Error(), "operator") {
		t.Fatalf("agent input during operator control err = %v", err)
	}
	if err := s.Act(ctx, ControllerOperator, InputEvent{Type: "type", Text: "hi"}); err != nil {
		t.Fatalf("operator input: %v", err)
	}
	if _, err := s.TakeOver(ControllerAgent); err != nil {
		t.Fatalf("hand back: %v", err)
	}
	if err := s.Act(ctx, ControllerOperator, InputEvent{Type: "click", X: 1, Y: 2}); err == nil {
		t.Fatal("operator input accepted after hand-back")
	}
	if _, err := s.TakeOver(Controller("robot")); err == nil {
		t.Fatal("unknown controller accepted")
	}
}

func TestSession_InputValidation(t *testing.T) {
	m, fake := newFakeManager(t, Options{})
	ctx := context.Background()
	s, err := m.Create(ctx, "")
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := s.Act(ctx, ControllerAgent, InputEvent{Type: "teleport"}); err == nil {
		t.Fatal("unknown input type accepted")
	}
	if err := s.Act(ctx, ControllerAgent, InputEvent{Type: "type"}); err == nil {
		t.Fatal("empty type accepted")
	}
	if err := s.Act(ctx, ControllerAgent, InputEvent{Type: "key", Key: "F13"}); err == nil {
		t.Fatal("unknown key accepted")
	}
	for _, key := range []string{"Enter", "Tab", "Escape", "Backspace", "Delete", "ArrowUp"} {
		if err := s.Act(ctx, ControllerAgent, InputEvent{Type: "key", Key: key}); err != nil {
			t.Fatalf("key %s: %v", key, err)
		}
	}
	if err := s.Act(ctx, ControllerAgent, InputEvent{Type: "click", X: 10, Y: 20}); err != nil {
		t.Fatalf("click: %v", err)
	}
	if err := s.Act(ctx, ControllerAgent, InputEvent{Type: "click", Label: "Learn more"}); err != nil {
		t.Fatalf("click by label: %v", err)
	}
	if fake.lastMouseX != 321 || fake.lastMouseY != 123 {
		t.Fatalf("label click dispatched at %d,%d, want the freshly resolved 321,123", fake.lastMouseX, fake.lastMouseY)
	}
	if err := s.Act(ctx, ControllerAgent, InputEvent{Type: "click", Selector: "#go"}); err != nil {
		t.Fatalf("click by selector: %v", err)
	}
	fake.mu.Lock()
	fake.missingEl = true
	fake.mu.Unlock()
	if err := s.Act(ctx, ControllerAgent, InputEvent{Type: "click", Label: "nothing here"}); err == nil ||
		!strings.Contains(err.Error(), "no element matches label") {
		t.Fatalf("missing label err = %v", err)
	}
	if err := s.Act(ctx, ControllerAgent, InputEvent{Type: "click", Selector: "#absent"}); err == nil ||
		!strings.Contains(err.Error(), "no element matches selector") {
		t.Fatalf("missing selector err = %v", err)
	}
	if err := s.Act(ctx, ControllerAgent, InputEvent{Type: "move", X: 10, Y: 20}); err != nil {
		t.Fatalf("move: %v", err)
	}
	if err := s.Act(ctx, ControllerAgent, InputEvent{Type: "scroll", X: 10, Y: 20, DeltaY: 100}); err != nil {
		t.Fatalf("scroll: %v", err)
	}
}

func TestSession_RefreshReadsTheCurrentPage(t *testing.T) {
	m, fake := newFakeManager(t, Options{})
	ctx := context.Background()
	s, err := m.Create(ctx, "")
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if _, err := s.Navigate(ctx, "https://example.com/start"); err != nil {
		t.Fatalf("navigate: %v", err)
	}
	// A click can navigate without the session knowing; a status read must
	// pick up the page's real address.
	fake.mu.Lock()
	fake.pageURL = "https://example.com/after-a-click"
	fake.title = "After"
	fake.mu.Unlock()
	st := s.Refresh(ctx)
	if st.URL != "https://example.com/after-a-click" || st.Title != "After" {
		t.Fatalf("refreshed status = %+v", st)
	}
}

func TestManager_SessionLimit(t *testing.T) {
	m, _ := newFakeManager(t, Options{MaxSessions: 1})
	ctx := context.Background()
	if _, err := m.Create(ctx, ""); err != nil {
		t.Fatalf("first create: %v", err)
	}
	if _, err := m.Create(ctx, ""); err == nil || !strings.Contains(err.Error(), "too many") {
		t.Fatalf("second create err = %v", err)
	}
}

func TestManager_ReapsIdleSessions(t *testing.T) {
	clock := time.Now()
	var mu sync.Mutex
	m, _ := newFakeManager(t, Options{
		IdleTimeout: time.Minute,
		Now: func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return clock
		},
	})
	ctx := context.Background()
	s, err := m.Create(ctx, "")
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	m.closeIdle()
	if _, ok := m.Get(s.ID); !ok {
		t.Fatal("fresh session was reaped")
	}
	mu.Lock()
	clock = clock.Add(2 * time.Minute)
	mu.Unlock()
	m.closeIdle()
	if _, ok := m.Get(s.ID); ok {
		t.Fatal("idle session survived the reaper")
	}
	if !s.Status().Closed {
		t.Fatal("reaped session was not closed")
	}
}

func TestManager_SortedListAndCloseAll(t *testing.T) {
	clock := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	m, _ := newFakeManager(t, Options{
		Now: func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return clock
		},
	})
	ctx := context.Background()
	first, err := m.Create(ctx, "")
	if err != nil {
		t.Fatalf("create first: %v", err)
	}
	mu.Lock()
	clock = clock.Add(time.Second)
	mu.Unlock()
	second, err := m.Create(ctx, "")
	if err != nil {
		t.Fatalf("create second: %v", err)
	}
	listed := m.List()
	if len(listed) != 2 || listed[0].ID != second.ID || listed[1].ID != first.ID {
		t.Fatalf("list order = %+v", listed)
	}
	m.Close()
	if _, ok := m.Get(first.ID); ok {
		t.Fatal("Close left a session registered")
	}
	if !first.Status().Closed || !second.Status().Closed {
		t.Fatal("Close did not close sessions")
	}
	// Closing again is harmless.
	m.Close()
}

func TestManager_CreateAfterCloseFails(t *testing.T) {
	m, _ := newFakeManager(t, Options{})
	m.Close()
	if _, err := m.Create(context.Background(), ""); err == nil {
		t.Fatal("Create succeeded on a closed manager")
	}
}

func TestCDPConn_CallErrorAndClose(t *testing.T) {
	fake := newFakeCDP(t)
	defer fake.Close()
	ctx := context.Background()
	conn, err := dialCDP(ctx, "ws://"+strings.TrimPrefix(fake.server.URL, "http://")+"/devtools/page/1")
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	if err := conn.Call(ctx, "Page.enable", nil, nil); err != nil {
		t.Fatalf("call: %v", err)
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if err := conn.Call(ctx, "Page.enable", nil, nil); err == nil {
		t.Fatal("call on a closed connection succeeded")
	}
}

func TestAttachBrowser_RejectsEndpointWithoutPage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/json/version":
			_ = json.NewEncoder(w).Encode(map[string]string{"Browser": "x"})
		case "/json/list":
			_ = json.NewEncoder(w).Encode([]map[string]string{})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	if _, err := attachBrowser(context.Background(), srv.URL); err == nil {
		t.Fatal("attached to an endpoint with no page target")
	}
	// An unreachable endpoint is an error, never a silent success.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	if _, err := attachBrowser(context.Background(), "http://"+addr); err == nil {
		t.Fatal("attached to a closed port")
	}
}

func TestFindBrowserBinary_ConfiguredMustExist(t *testing.T) {
	if got := findBrowserBinary("/definitely/not/a/browser"); got != "" {
		t.Fatalf("configured nonexistent binary resolved to %q", got)
	}
	t.Setenv(BrowserBinaryEnv, "/also/not/a/browser")
	if got := findBrowserBinary(""); got != "" {
		t.Fatalf("env binary resolved to %q", got)
	}
}
