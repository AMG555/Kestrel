package livebrowser

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// Controller names who may drive the session's input right now.
type Controller string

const (
	// ControllerAgent means the agent's own browser tools drive the session.
	ControllerAgent Controller = "agent"
	// ControllerOperator means a human has taken over; agent input is refused
	// until the operator releases control.
	ControllerOperator Controller = "operator"
)

// Status is a session's observable state, safe to hand to the console or an
// agent tool.
type Status struct {
	ID                 string     `json:"id"`
	ConversationID     string     `json:"conversation_id,omitempty"`
	URL                string     `json:"url"`
	Title              string     `json:"title"`
	Controller         Controller `json:"controller"`
	ControllerSince    time.Time  `json:"controller_since"`
	CreatedAt          time.Time  `json:"created_at"`
	LastActivity       time.Time  `json:"last_activity"`
	IdleTimeoutSeconds int64      `json:"idle_timeout_seconds"`
	// ViewportWidth and ViewportHeight are the captured viewport in CSS pixels,
	// so a client can map a click on the frame to page coordinates.
	ViewportWidth  int    `json:"viewport_width"`
	ViewportHeight int    `json:"viewport_height"`
	Version        string `json:"version,omitempty"`
	Closed         bool   `json:"closed"`
}

// InputEvent is one operator or agent input action, expressed in CSS pixels of
// the captured viewport.
type InputEvent struct {
	// Type is click, move, type, key or scroll.
	Type   string `json:"type"`
	X      int    `json:"x,omitempty"`
	Y      int    `json:"y,omitempty"`
	Button string `json:"button,omitempty"`
	Text   string `json:"text,omitempty"`
	Key    string `json:"key,omitempty"`
	DeltaX int    `json:"delta_x,omitempty"`
	DeltaY int    `json:"delta_y,omitempty"`

	// Selector and Label target a click at an element instead of a pixel. A
	// page can reflow between a snapshot and a click, so resolving the element
	// at dispatch time is the reliable way to hit a control; X and Y are the
	// fallback (and what the console sends, since a human clicks a picture).
	Selector string `json:"selector,omitempty"`
	Label    string `json:"label,omitempty"`
}

// Session is one browser: a page target over DevTools, a controller lease, and
// the last captured frame. Every method is safe for concurrent use.
type Session struct {
	ID             string
	ConversationID string
	CreatedAt      time.Time
	Version        string
	width          int
	height         int

	cdp          *cdpConn
	cleanup      func()
	scope        *Scope
	allowPrivate bool
	navTimeout   time.Duration
	idle         time.Duration
	now          func() time.Time
	network      *networkCapture
	lifeCtx      context.Context
	lifeCancel   context.CancelFunc
	navMu        sync.Mutex
	closeOnce    sync.Once

	mu              sync.RWMutex
	controller      Controller
	controllerSince time.Time
	url             string
	title           string
	lastActivity    time.Time
	frame           []byte
	frameAt         time.Time
	closed          bool
}

func newSession(id, conversationID string, cdp, guard *cdpConn, cleanup func(), version string, width, height int, opts Options, scope *Scope) *Session {
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	idle := opts.IdleTimeout
	if idle <= 0 {
		idle = DefaultIdleTimeout
	}
	lifeCtx, lifeCancel := context.WithCancel(context.Background())
	s := &Session{
		ID:             id,
		ConversationID: conversationID,
		CreatedAt:      now(),
		Version:        version,
		width:          width,
		height:         height,
		cdp:            cdp,
		cleanup:        cleanup,
		scope:          scope,
		allowPrivate:   opts.AllowPrivate,
		navTimeout:     opts.navigateTimeout(),
		idle:           idle,
		now:            now,
		lifeCtx:        lifeCtx,
		lifeCancel:     lifeCancel,
		controller:     ControllerAgent,
		url:            "about:blank",
		title:          "about:blank",
		lastActivity:   now(),
	}
	if opts.NetworkCapture {
		s.network = newNetworkCapture(now)
	}
	if cdp != nil {
		cdp.setEventHandler(s.onCDPEvent)
	}
	if guard != nil {
		go func() {
			select {
			case <-s.lifeCtx.Done():
			case <-guard.done:
				s.Close()
			}
		}()
	}
	return s
}

// Status returns the session's current state.
func (s *Session) Status() Status {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return Status{
		ID:                 s.ID,
		ConversationID:     s.ConversationID,
		URL:                s.url,
		Title:              s.title,
		Controller:         s.controller,
		ControllerSince:    s.controllerSince,
		CreatedAt:          s.CreatedAt,
		LastActivity:       s.lastActivity,
		IdleTimeoutSeconds: int64(s.idle.Seconds()),
		ViewportWidth:      s.width,
		ViewportHeight:     s.height,
		Version:            s.Version,
		Closed:             s.closed,
	}
}

// Touch records activity, keeping the idle reaper from closing a session that is
// still being watched.
func (s *Session) Touch() {
	s.mu.Lock()
	s.lastActivity = s.now()
	s.mu.Unlock()
}

// IdleFor reports how long the session has been idle.
func (s *Session) IdleFor() time.Duration {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.now().Sub(s.lastActivity)
}

// TakeOver hands control to who. It is idempotent, and an operator take-over
// does not expire on its own: the operator releases it explicitly.
func (s *Session) TakeOver(who Controller) (Status, error) {
	if who != ControllerAgent && who != ControllerOperator {
		return s.Status(), fmt.Errorf("unknown controller %q", who)
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return s.Status(), fmt.Errorf("session is closed")
	}
	if s.controller != who {
		s.controller = who
		s.controllerSince = s.now()
	}
	s.lastActivity = s.now()
	s.mu.Unlock()
	return s.Status(), nil
}

// Bounds for the smaller DevTools calls made during navigation. They are
// variables so the package tests can shorten them; production values keep one
// stalled page or evaluate from pinning a tool call until its outer deadline.
var (
	readyWaitTimeout    = 10 * time.Second
	evaluateCallTimeout = 2 * time.Second
	refreshCallTimeout  = 2 * time.Second
)

// Navigate opens url in the session, waits for the page to finish loading and
// refreshes the observed URL and title. The URL passes the project scope (when
// bound) and global egress guard on top of CheckNavigation. Page.navigate is
// bounded by the session's NavigateTimeout; when it times out
// the page may still be loading, so the error says so and browser_snapshot can
// read whatever loaded instead of the call hanging for the whole outer timeout.
func (s *Session) Navigate(ctx context.Context, rawURL string) (Status, error) {
	u, err := checkTargetURL(ctx, s.scope, s.allowPrivate, rawURL)
	if err != nil {
		return s.Status(), err
	}
	s.navMu.Lock()
	defer s.navMu.Unlock()

	navTimeout := s.navTimeout
	if navTimeout <= 0 {
		navTimeout = DefaultNavigateTimeout
	}
	navCtx, cancel := context.WithTimeout(ctx, navTimeout)
	defer cancel()

	var res struct {
		FrameID   string `json:"frameId"`
		ErrorText string `json:"errorText"`
	}
	if err := s.cdp.Call(navCtx, "Page.navigate", map[string]interface{}{"url": u.String()}, &res); err != nil {
		if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
			s.refreshBestEffort(ctx)
			return s.Status(), fmt.Errorf("navigation to %s did not complete within %s; the page may still be loading, so call browser_snapshot to read the current page: %w", u.String(), navTimeout, err)
		}
		return s.Status(), err
	}
	if res.ErrorText != "" {
		return s.Status(), fmt.Errorf("navigation failed: %s", res.ErrorText)
	}
	s.waitReady(ctx)
	s.refreshBestEffort(ctx)
	return s.Status(), nil
}

// refreshBestEffort re-reads URL and title under a short independent bound, so
// a stalled page cannot hold up navigation or a tool response.
func (s *Session) refreshBestEffort(ctx context.Context) {
	refreshCtx, cancel := context.WithTimeout(ctx, refreshCallTimeout)
	defer cancel()
	_ = s.refresh(refreshCtx)
}

// waitReady polls the document until it has finished loading, so a screenshot
// taken right after a navigation shows the page and not its blank predecessor.
// Each poll is bounded independently of the outer context: when the page's main
// thread stalls, Runtime.evaluate stops answering, and waiting on the outer
// deadline would defeat the overall ready-wait budget.
func (s *Session) waitReady(ctx context.Context) {
	deadline := time.Now().Add(readyWaitTimeout)
	for {
		if ctx.Err() != nil || time.Now().After(deadline) {
			return
		}
		remaining := time.Until(deadline)
		callTimeout := evaluateCallTimeout
		if callTimeout <= 0 || remaining < callTimeout {
			callTimeout = remaining
		}
		callCtx, cancel := context.WithTimeout(ctx, callTimeout)
		var out evalResult
		expr := "document.readyState"
		err := s.cdp.Call(callCtx, "Runtime.evaluate", map[string]interface{}{
			"expression": expr, "returnByValue": true,
		}, &out)
		cancel()
		if err == nil && out.String() == "complete" {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// evalResult is the shape of Runtime.evaluate's result object. A by-value
// evaluation carries the value as raw JSON.
type evalResult struct {
	Result struct {
		Value json.RawMessage `json:"value"`
	} `json:"result"`
}

// String returns the evaluated value when it is a JSON string.
func (r evalResult) String() string {
	var s string
	if err := json.Unmarshal(r.Result.Value, &s); err != nil {
		return ""
	}
	return s
}

// Refresh re-reads the page's address and title. Status alone is the last
// observation, which can lag behind a click that navigated the page, so a
// status read refreshes first and falls back to the cached values on error.
func (s *Session) Refresh(ctx context.Context) Status {
	_ = s.refresh(ctx)
	return s.Status()
}

// refresh reads the page's current URL and title.
func (s *Session) refresh(ctx context.Context) error {
	expr := `JSON.stringify({url: location.href, title: document.title})`
	var out evalResult
	if err := s.cdp.Call(ctx, "Runtime.evaluate", map[string]interface{}{
		"expression": expr, "returnByValue": true,
	}, &out); err != nil {
		return err
	}
	var page struct {
		URL   string `json:"url"`
		Title string `json:"title"`
	}
	// The expression evaluates to a JSON string, so the value is decoded
	// twice: once out of the protocol envelope, once out of the string.
	if err := json.Unmarshal([]byte(out.String()), &page); err != nil {
		return err
	}
	s.mu.Lock()
	s.url = page.URL
	s.title = page.Title
	s.lastActivity = s.now()
	s.mu.Unlock()
	return nil
}

// Element is one interactive thing on the page with its box in CSS pixels. It is
// what lets an agent click a control it has read about, since it never receives
// pixels and cannot guess where a button is.
type Element struct {
	Tag      string `json:"tag"`
	Type     string `json:"type,omitempty"`
	Text     string `json:"text,omitempty"`
	X        int    `json:"x"`
	Y        int    `json:"y"`
	Width    int    `json:"width"`
	Height   int    `json:"height"`
	Disabled bool   `json:"disabled,omitempty"`
	Href     string `json:"href,omitempty"`
}

// Page is what the live page currently says: its address, title, bounded text
// and the interactive elements, each with the box a click must target.
type Page struct {
	URL      string    `json:"url"`
	Title    string    `json:"title"`
	Text     string    `json:"text"`
	Elements []Element `json:"elements"`
}

// Snapshot returns the page's URL, title, a bounded text extraction and the
// positioned interactive elements, which is what lets an agent reason about and
// drive a page without receiving pixels.
func (s *Session) Snapshot(ctx context.Context) (Page, error) {
	expr := `JSON.stringify((() => {
  const els = [];
  const sel = 'a,button,input,textarea,select,summary,[role="button"],[role="link"],[contenteditable="true"],[onclick]';
  const onScreen = [], offScreen = [];
  for (const el of document.querySelectorAll(sel)) {
    const r = el.getBoundingClientRect();
    const st = getComputedStyle(el);
    if (r.width < 4 || r.height < 4 || st.visibility === 'hidden' || st.display === 'none') continue;
    const label = (el.innerText || el.value || el.getAttribute('aria-label') ||
      el.getAttribute('placeholder') || el.getAttribute('name') || '').trim().replace(/\s+/g, ' ').slice(0, 80);
    const item = {tag: el.tagName.toLowerCase(), type: el.type || '', text: label,
      x: Math.round(r.left), y: Math.round(r.top),
      width: Math.round(r.width), height: Math.round(r.height),
      disabled: !!el.disabled, href: el.href || el.getAttribute('href') || ''};
    // Rank what the operator can actually see first: hidden skip links and
    // off-screen footer controls would otherwise crowd out the page.
    (r.bottom > 0 && r.right > 0 && r.top < innerHeight && r.left < innerWidth ? onScreen : offScreen).push(item);
    if (onScreen.length >= 40) break;
  }
  return {url: location.href, title: document.title,
    text: (document.body ? document.body.innerText : '').slice(0, 4000),
    elements: onScreen.concat(offScreen).slice(0, 40)};
})())`
	var out evalResult
	if err := s.cdp.Call(ctx, "Runtime.evaluate", map[string]interface{}{
		"expression": expr, "returnByValue": true,
	}, &out); err != nil {
		return Page{}, err
	}
	var page Page
	// The expression evaluates to a JSON string, so the value is decoded
	// twice: once out of the protocol envelope, once out of the string.
	if err := json.Unmarshal([]byte(out.String()), &page); err != nil {
		return Page{}, fmt.Errorf("decode page snapshot: %w", err)
	}
	if page.Elements == nil {
		page.Elements = []Element{}
	}
	s.mu.Lock()
	s.url = page.URL
	s.title = page.Title
	s.lastActivity = s.now()
	s.mu.Unlock()
	return page, nil
}

// Screenshot captures the current viewport as JPEG, caching a frame for a short
// window so several viewers polling at once cost one capture.
func (s *Session) Screenshot(ctx context.Context) ([]byte, time.Time, error) {
	s.mu.RLock()
	if len(s.frame) > 0 && s.now().Sub(s.frameAt) < frameCacheTTL {
		frame, at := s.frame, s.frameAt
		s.mu.RUnlock()
		return frame, at, nil
	}
	s.mu.RUnlock()

	var shot struct {
		Data string `json:"data"`
	}
	if err := s.cdp.Call(ctx, "Page.captureScreenshot", map[string]interface{}{
		"format": "jpeg", "quality": 70, "captureBeyondViewport": false,
	}, &shot); err != nil {
		return nil, time.Time{}, err
	}
	raw, err := base64.StdEncoding.DecodeString(shot.Data)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("decode screenshot: %w", err)
	}
	at := s.now()
	s.mu.Lock()
	s.frame = raw
	s.frameAt = at
	s.lastActivity = at
	s.mu.Unlock()
	return raw, at, nil
}

// frameCacheTTL is how long a captured frame is reused.
const frameCacheTTL = 250 * time.Millisecond

// Act applies one input event on behalf of actor. Control is a lease: the actor
// must currently hold it, so an agent cannot fight an operator for the page (or
// the reverse).
func (s *Session) Act(ctx context.Context, actor Controller, ev InputEvent) error {
	s.mu.RLock()
	holder := s.controller
	closed := s.closed
	s.mu.RUnlock()
	if closed {
		return fmt.Errorf("session is closed")
	}
	if holder != actor {
		return fmt.Errorf("session is controlled by the %s", holder)
	}
	if err := s.dispatch(ctx, ev); err != nil {
		return err
	}
	s.Touch()
	return nil
}

func (s *Session) dispatch(ctx context.Context, ev InputEvent) error {
	switch strings.ToLower(strings.TrimSpace(ev.Type)) {
	case "click":
		if ev.Selector != "" || ev.Label != "" {
			x, y, err := s.resolveTarget(ctx, ev.Selector, ev.Label)
			if err != nil {
				return err
			}
			ev.X, ev.Y = x, y
		}
		button := ev.Button
		if button == "" {
			button = "left"
		}
		base := map[string]interface{}{
			"x": ev.X, "y": ev.Y, "button": button, "clickCount": 1,
		}
		down := map[string]interface{}{"type": "mousePressed"}
		up := map[string]interface{}{"type": "mouseReleased"}
		for k, v := range base {
			down[k] = v
			up[k] = v
		}
		// Move first so hover-only handlers see the pointer before the press.
		if err := s.cdp.Call(ctx, "Input.dispatchMouseEvent", map[string]interface{}{
			"type": "mouseMoved", "x": ev.X, "y": ev.Y, "button": button,
		}, nil); err != nil {
			return err
		}
		if err := s.cdp.Call(ctx, "Input.dispatchMouseEvent", down, nil); err != nil {
			return err
		}
		return s.cdp.Call(ctx, "Input.dispatchMouseEvent", up, nil)
	case "move":
		return s.cdp.Call(ctx, "Input.dispatchMouseEvent", map[string]interface{}{
			"type": "mouseMoved", "x": ev.X, "y": ev.Y,
		}, nil)
	case "scroll":
		return s.cdp.Call(ctx, "Input.dispatchMouseEvent", map[string]interface{}{
			"type": "mouseWheel", "x": ev.X, "y": ev.Y, "deltaX": ev.DeltaX, "deltaY": ev.DeltaY,
		}, nil)
	case "type":
		if ev.Text == "" {
			return fmt.Errorf("type requires text")
		}
		return s.cdp.Call(ctx, "Input.insertText", map[string]interface{}{"text": ev.Text}, nil)
	case "key":
		key, ok := namedKey(ev.Key)
		if !ok {
			return fmt.Errorf("unsupported key %q", ev.Key)
		}
		down := map[string]interface{}{
			"type": "keyDown", "key": key.key, "code": key.code, "windowsVirtualKeyCode": key.vk,
		}
		if key.text != "" {
			down["text"] = key.text
		}
		if err := s.cdp.Call(ctx, "Input.dispatchKeyEvent", down, nil); err != nil {
			return err
		}
		return s.cdp.Call(ctx, "Input.dispatchKeyEvent", map[string]interface{}{
			"type": "keyUp", "key": key.key, "code": key.code, "windowsVirtualKeyCode": key.vk,
		}, nil)
	default:
		return fmt.Errorf("unknown input type %q (want click, move, type, key or scroll)", ev.Type)
	}
}

// resolveTarget finds an element's current center: by CSS selector, or by its
// visible label (inner text, value, placeholder or aria-label), so a click hits
// where the control is now rather than where a snapshot once saw it.
func (s *Session) resolveTarget(ctx context.Context, selector, label string) (x, y int, err error) {
	var expr string
	if selector != "" {
		quoted, err := json.Marshal(selector)
		if err != nil {
			return 0, 0, err
		}
		expr = `JSON.stringify((() => {
  const el = document.querySelector(` + string(quoted) + `);
  if (!el) return null;
  el.scrollIntoView({block: 'center', inline: 'center'});
  const r = el.getBoundingClientRect();
  return {x: Math.round(r.left + r.width / 2), y: Math.round(r.top + r.height / 2)};
})())`
	} else {
		quoted, err := json.Marshal(strings.ToLower(strings.TrimSpace(label)))
		if err != nil {
			return 0, 0, err
		}
		expr = `JSON.stringify((() => {
  const want = ` + string(quoted) + `;
  const sel = 'a,button,input,textarea,select,summary,[role="button"],[role="link"],[contenteditable="true"],[onclick]';
  const text = el => (el.innerText || el.value || el.getAttribute('aria-label') || el.getAttribute('placeholder') || '').trim().replace(/\s+/g, ' ').toLowerCase();
  const els = [...document.querySelectorAll(sel)];
  const el = els.find(e => text(e) === want) || els.find(e => text(e).includes(want));
  if (!el) return null;
  el.scrollIntoView({block: 'center', inline: 'center'});
  const r = el.getBoundingClientRect();
  return {x: Math.round(r.left + r.width / 2), y: Math.round(r.top + r.height / 2)};
})())`
	}
	var out evalResult
	if err := s.cdp.Call(ctx, "Runtime.evaluate", map[string]interface{}{
		"expression": expr, "returnByValue": true,
	}, &out); err != nil {
		return 0, 0, err
	}
	var box *struct {
		X int `json:"x"`
		Y int `json:"y"`
	}
	if err := json.Unmarshal([]byte(out.String()), &box); err != nil {
		return 0, 0, fmt.Errorf("decode element position: %w", err)
	}
	if box == nil {
		if selector != "" {
			return 0, 0, fmt.Errorf("no element matches selector %q", selector)
		}
		return 0, 0, fmt.Errorf("no element matches label %q", label)
	}
	return box.X, box.Y, nil
}

type keySpec struct {
	key  string
	code string
	vk   int
	text string
}

// namedKeys are the non-text keys an operator most needs; everything else is
// typed as text through Input.insertText.
var namedKeys = map[string]keySpec{
	"Enter":      {key: "Enter", code: "Enter", vk: 13, text: "\r"},
	"Tab":        {key: "Tab", code: "Tab", vk: 9},
	"Escape":     {key: "Escape", code: "Escape", vk: 27},
	"Backspace":  {key: "Backspace", code: "Backspace", vk: 8},
	"Delete":     {key: "Delete", code: "Delete", vk: 46},
	"ArrowUp":    {key: "ArrowUp", code: "ArrowUp", vk: 38},
	"ArrowDown":  {key: "ArrowDown", code: "ArrowDown", vk: 40},
	"ArrowLeft":  {key: "ArrowLeft", code: "ArrowLeft", vk: 37},
	"ArrowRight": {key: "ArrowRight", code: "ArrowRight", vk: 39},
}

func namedKey(name string) (keySpec, bool) {
	spec, ok := namedKeys[strings.TrimSpace(name)]
	return spec, ok
}

// Close tears down the browser and its profile. It is safe to call twice.
func (s *Session) Close() {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		s.mu.Unlock()
		if s.lifeCancel != nil {
			s.lifeCancel()
		}
		if s.cdp != nil {
			_ = s.cdp.Close()
		}
		if s.cleanup != nil {
			s.cleanup()
		}
	})
}
