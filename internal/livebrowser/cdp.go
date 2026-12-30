package livebrowser

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

// cdpError is the error object a DevTools response may carry.
type cdpError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    string `json:"data,omitempty"`
}

func (e *cdpError) Error() string {
	if e.Data != "" {
		return fmt.Sprintf("%s (%s)", e.Message, e.Data)
	}
	return e.Message
}

// cdpMessage is one DevTools-protocol frame: a response (id), an event
// (method/params) or an error.
type cdpMessage struct {
	ID     int64           `json:"id,omitempty"`
	Method string          `json:"method,omitempty"`
	Params json.RawMessage `json:"params,omitempty"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  *cdpError       `json:"error,omitempty"`
}

// cdpConn is a minimal DevTools client over one WebSocket. It multiplexes
// requests by id and discards events it does not subscribe to, which is all a
// page session needs.
type cdpConn struct {
	ws   *websocket.Conn
	next atomic.Int64
	wmu  sync.Mutex
	mu   sync.Mutex
	pend map[int64]chan cdpMessage
	// eventHandler receives protocol events (frames without an id). It runs on
	// the read loop and must not block or issue another CDP call.
	eventHandler func(method string, params json.RawMessage)
	done         chan struct{}
	fail         error
	once         sync.Once
}

// setEventHandler installs the callback that receives protocol events. Only
// one handler is supported; the session owns it for its lifetime.
func (c *cdpConn) setEventHandler(fn func(method string, params json.RawMessage)) {
	c.mu.Lock()
	c.eventHandler = fn
	c.mu.Unlock()
}

// dialCDP connects to a page's DevTools WebSocket endpoint. No Origin header is
// sent, so a default Chromium accepts the connection (it rejects unknown
// origins unless started with --remote-allow-origins).
func dialCDP(ctx context.Context, wsURL string) (*cdpConn, error) {
	dialer := websocket.Dialer{HandshakeTimeout: 10 * time.Second, EnableCompression: true}
	ws, resp, err := dialer.DialContext(ctx, wsURL, nil)
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
		return nil, fmt.Errorf("connect to devtools: %w", err)
	}
	c := &cdpConn{ws: ws, pend: make(map[int64]chan cdpMessage), done: make(chan struct{})}
	go c.readLoop()
	return c, nil
}

func (c *cdpConn) readLoop() {
	defer close(c.done)
	for {
		var msg cdpMessage
		if err := c.ws.ReadJSON(&msg); err != nil {
			c.failAll(err)
			return
		}
		if msg.ID == 0 {
			if msg.Method == "" {
				continue
			}
			c.mu.Lock()
			h := c.eventHandler
			c.mu.Unlock()
			if h != nil {
				h(msg.Method, msg.Params)
			}
			continue
		}
		c.mu.Lock()
		ch := c.pend[msg.ID]
		delete(c.pend, msg.ID)
		c.mu.Unlock()
		if ch != nil {
			ch <- msg
		}
	}
}

// failAll records the first transport failure and fails every waiting call.
func (c *cdpConn) failAll(err error) {
	c.once.Do(func() {
		c.mu.Lock()
		c.fail = err
		for id, ch := range c.pend {
			ch <- cdpMessage{ID: id, Error: &cdpError{Message: "devtools connection closed: " + err.Error()}}
			delete(c.pend, id)
		}
		c.mu.Unlock()
	})
}

// Call sends one protocol command and waits for its result, decoding it into out
// when out is non-nil.
func (c *cdpConn) Call(ctx context.Context, method string, params, out interface{}) error {
	return c.call(ctx, "", method, params, out)
}

// callWithSession sends one protocol command on a flattened DevTools session
// (the browser-level target connection uses these for child sessions).
func (c *cdpConn) callWithSession(ctx context.Context, sessionID, method string, params, out interface{}) error {
	return c.call(ctx, sessionID, method, params, out)
}

func (c *cdpConn) call(ctx context.Context, sessionID, method string, params, out interface{}) error {
	id := c.next.Add(1)
	ch := make(chan cdpMessage, 1)

	c.mu.Lock()
	if c.fail != nil {
		err := c.fail
		c.mu.Unlock()
		return fmt.Errorf("%s: %w", method, err)
	}
	c.pend[id] = ch
	c.mu.Unlock()

	payload := map[string]interface{}{"id": id, "method": method}
	if sessionID != "" {
		payload["sessionId"] = sessionID
	}
	if params != nil {
		payload["params"] = params
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		c.removePending(id)
		return fmt.Errorf("encode %s: %w", method, err)
	}

	c.wmu.Lock()
	_ = c.ws.SetWriteDeadline(time.Now().Add(10 * time.Second))
	err = c.ws.WriteMessage(websocket.TextMessage, raw)
	c.wmu.Unlock()
	if err != nil {
		c.removePending(id)
		return fmt.Errorf("send %s: %w", method, err)
	}

	select {
	case <-ctx.Done():
		c.removePending(id)
		return ctx.Err()
	case msg := <-ch:
		if msg.Error != nil {
			return fmt.Errorf("%s: %w", method, msg.Error)
		}
		if out != nil && len(msg.Result) > 0 {
			if err := json.Unmarshal(msg.Result, out); err != nil {
				return fmt.Errorf("decode %s result: %w", method, err)
			}
		}
		return nil
	}
}

func (c *cdpConn) removePending(id int64) {
	c.mu.Lock()
	delete(c.pend, id)
	c.mu.Unlock()
}

// Close tears the connection down. It is safe to call more than once.
func (c *cdpConn) Close() error {
	c.failAll(fmt.Errorf("closed by caller"))
	c.wmu.Lock()
	defer c.wmu.Unlock()
	return c.ws.Close()
}
