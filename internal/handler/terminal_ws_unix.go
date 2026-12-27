//go:build !windows

package handler

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/creack/pty"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
)

// terminalResize is sent by the frontend when the xterm.js terminal is resized.
type terminalResize struct {
	Type string `json:"type"`
	Cols uint16 `json:"cols"`
	Rows uint16 `json:"rows"`
}

// terminalOriginAllowed validates browser Origins on the terminal WebSocket
// handshake to prevent cross-site WebSocket hijacking (cookie or query-token
// auth would otherwise be usable from another site). Same-host origins and exact
// configured server.cors_allowed_origins entries are accepted; non-browser
// clients that send no Origin header still need a valid authenticated session.
func terminalOriginAllowed(r *http.Request, allowedOrigins []string) bool {
	if r == nil {
		return false
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	u, ok := parseTerminalOrigin(origin)
	if !ok {
		return false
	}
	if (strings.EqualFold(u.Scheme, "http") || strings.EqualFold(u.Scheme, "https")) && strings.EqualFold(u.Host, r.Host) {
		return true
	}
	normalized := strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
	for _, allowed := range allowedOrigins {
		allowedURL, ok := parseTerminalOrigin(allowed)
		if !ok {
			continue
		}
		if strings.ToLower(allowedURL.Scheme)+"://"+strings.ToLower(allowedURL.Host) == normalized {
			return true
		}
	}
	return false
}

func parseTerminalOrigin(raw string) (*url.URL, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "*" || strings.EqualFold(raw, "null") {
		return nil, false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" || u.User != nil ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return nil, false
	}
	return u, true
}

// RunCommandWS provides a true interactive shell: a long-lived session based on WebSocket + PTY.
// After the frontend establishes a WebSocket connection, all keyboard input is forwarded to the shell, and the shell output is written back to the frontend in real time.
func (h *TerminalHandler) RunCommandWS(c *gin.Context) {
	if h.rejectIfDisabled(c) {
		return
	}
	upgrader := websocket.Upgrader{
		CheckOrigin: func(r *http.Request) bool {
			return terminalOriginAllowed(r, h.allowedOrigins)
		},
	}
	conn, err := upgrader.Upgrade(c.Writer, c.Request, nil)
	if err != nil {
		return
	}
	defer conn.Close()

	// Start an interactive shell; prefer bash, fall back to sh if not found.
	shell := "bash"
	if _, err := exec.LookPath(shell); err != nil {
		shell = "sh"
	}
	cmd := exec.Command(shell)
	cmd.Env = append(os.Environ(),
		"COLUMNS=80",
		"LINES=24",
		"TERM=xterm-256color",
	)

	// Use 80x24 as a safe default; the frontend will send the actual size immediately after connecting.
	ptmx, err := pty.StartWithSize(cmd, &pty.Winsize{Cols: 80, Rows: 24})
	if err != nil {
		if h.audit != nil {
			h.audit.RecordFail(c, "terminal", "ws_session", "failed to start interactive terminal session: "+err.Error(), map[string]interface{}{"shell": shell})
		}
		return
	}
	defer ptmx.Close()
	startedAt := time.Now()
	if h.audit != nil {
		h.audit.RecordOK(c, "terminal", "ws_open", "interactive terminal session opened", "terminal", "", map[string]interface{}{"shell": shell})
	}
	defer func() {
		if h.audit != nil {
			h.audit.RecordOK(c, "terminal", "ws_close", "interactive terminal session closed", "terminal", "", map[string]interface{}{
				"shell":       shell,
				"duration_ms": time.Since(startedAt).Milliseconds(),
			})
		}
	}()

	// Shell -> WebSocket: forward PTY output to the frontend in real time.
	doneChan := make(chan struct{})
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := ptmx.Read(buf)
			if n > 0 {
				_ = conn.WriteMessage(websocket.BinaryMessage, buf[:n])
			}
			if err != nil {
				break
			}
		}
		close(doneChan)
	}()

	// WebSocket -> Shell: write frontend input to the PTY (including sudo password, Ctrl+C, etc.).
	conn.SetReadLimit(64 * 1024)
	_ = conn.SetReadDeadline(time.Now().Add(terminalTimeout))
	conn.SetPongHandler(func(string) error {
		_ = conn.SetReadDeadline(time.Now().Add(terminalTimeout))
		return nil
	})

	for {
		msgType, data, err := conn.ReadMessage()
		if err != nil {
			_ = cmd.Process.Kill()
			break
		}
		if msgType != websocket.TextMessage && msgType != websocket.BinaryMessage {
			continue
		}
		if len(data) == 0 {
			continue
		}
		// Check if this is a resize message (JSON with type:"resize")
		if msgType == websocket.TextMessage && len(data) > 0 && data[0] == '{' {
			var resize terminalResize
			if json.Unmarshal(data, &resize) == nil && resize.Type == "resize" && resize.Cols > 0 && resize.Rows > 0 {
				_ = pty.Setsize(ptmx, &pty.Winsize{Cols: resize.Cols, Rows: resize.Rows})
				continue
			}
		}
		if _, err := ptmx.Write(data); err != nil {
			_ = cmd.Process.Kill()
			break
		}
	}

	<-doneChan
}
