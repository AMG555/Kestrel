// Package handler serves the live browser: session lifecycle, navigation, a
// text snapshot, input injection and the frame stream the console renders. The
// browser process itself is owned by internal/livebrowser; this handler only
// translates HTTP into session calls and reports availability honestly.
package handler

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"kestrel/internal/livebrowser"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

// BrowserHandler serves the live browser API.
type BrowserHandler struct {
	manager *livebrowser.Manager
	logger  *zap.Logger
}

// NewBrowserHandler returns a handler over the manager. A nil or disabled
// manager is accepted: the API then reports the feature as unavailable instead
// of dereferencing anything.
func NewBrowserHandler(manager *livebrowser.Manager, logger *zap.Logger) *BrowserHandler {
	return &BrowserHandler{manager: manager, logger: logger}
}

// availability reports whether a session could start, and why not.
func (h *BrowserHandler) availability(c *gin.Context) bool {
	enabled := h != nil && h.manager.Enabled()
	available := h != nil && h.manager.Available()
	reason := ""
	if h != nil {
		reason = h.manager.UnavailableReason()
	}
	if !available {
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"error":     "live browser is unavailable",
			"enabled":   enabled,
			"available": false,
			"reason":    reason,
		})
		return false
	}
	return true
}

func (h *BrowserHandler) session(c *gin.Context) (*livebrowser.Session, bool) {
	id := strings.TrimSpace(c.Param("id"))
	if id == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "session id is required"})
		return nil, false
	}
	s, ok := h.manager.Get(id)
	if !ok {
		c.JSON(http.StatusNotFound, gin.H{"error": "no live browser session with id " + id})
		return nil, false
	}
	return s, true
}

func (h *BrowserHandler) fail(c *gin.Context, action string, err error) {
	if h.logger != nil {
		h.logger.Warn("live browser "+action+" failed", zap.Error(err))
	}
	c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
}

// List reports availability and every open session.
func (h *BrowserHandler) List(c *gin.Context) {
	if h == nil || h.manager == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "live browser is unavailable", "enabled": false, "available": false})
		return
	}
	sessions := h.manager.List()
	c.JSON(http.StatusOK, gin.H{
		"enabled":   h.manager.Enabled(),
		"available": h.manager.Available(),
		"reason":    h.manager.UnavailableReason(),
		"count":     len(sessions),
		"sessions":  sessions,
	})
}

// Create starts a session.
func (h *BrowserHandler) Create(c *gin.Context) {
	if !h.availability(c) {
		return
	}
	var body struct {
		ConversationID string `json:"conversation_id"`
	}
	// An empty body is allowed: a session not tied to a run is still useful.
	if err := c.ShouldBindJSON(&body); err != nil && err != io.EOF {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body: " + err.Error()})
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 40*time.Second)
	defer cancel()
	s, err := h.manager.Create(ctx, strings.TrimSpace(body.ConversationID))
	if err != nil {
		status := http.StatusBadGateway
		if err == livebrowser.ErrUnavailable {
			status = http.StatusServiceUnavailable
		}
		c.JSON(status, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusCreated, s.Status())
}

// Get returns one session's status and counts as a viewer touch. The status is
// refreshed from the page first: a click can navigate without the session
// knowing, and a stale address would mislead whoever reads only the status.
func (h *BrowserHandler) Get(c *gin.Context) {
	if !h.availability(c) {
		return
	}
	s, ok := h.session(c)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
	defer cancel()
	status := s.Refresh(ctx)
	s.Touch()
	c.JSON(http.StatusOK, status)
}

// Close ends one session.
func (h *BrowserHandler) Close(c *gin.Context) {
	if !h.availability(c) {
		return
	}
	s, ok := h.session(c)
	if !ok {
		return
	}
	h.manager.CloseSession(s.ID)
	c.JSON(http.StatusOK, gin.H{"closed": true, "id": s.ID})
}

// Navigate opens a URL in the session.
func (h *BrowserHandler) Navigate(c *gin.Context) {
	if !h.availability(c) {
		return
	}
	s, ok := h.session(c)
	if !ok {
		return
	}
	var body struct {
		URL string `json:"url"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body: " + err.Error()})
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 45*time.Second)
	defer cancel()
	status, err := s.Navigate(ctx, body.URL)
	if err != nil {
		// A refused navigation is the caller's mistake; a browser failure is
		// upstream. Distinguish them so the console can show the right thing.
		if strings.Contains(err.Error(), "refusing") || strings.Contains(err.Error(), "not http or https") ||
			strings.Contains(err.Error(), "url is empty") || strings.Contains(err.Error(), "url has no host") ||
			strings.Contains(err.Error(), "private address") {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		h.fail(c, "navigate", err)
		return
	}
	c.JSON(http.StatusOK, status)
}

// Snapshot returns the page's URL, title and a bounded text extraction.
func (h *BrowserHandler) Snapshot(c *gin.Context) {
	if !h.availability(c) {
		return
	}
	s, ok := h.session(c)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 20*time.Second)
	defer cancel()
	page, err := s.Snapshot(ctx)
	if err != nil {
		h.fail(c, "snapshot", err)
		return
	}
	c.JSON(http.StatusOK, page)
}

// Network returns the session's bounded captured request metadata: method,
// redacted URL, resource type, status, MIME type, timing, failure and redirect
// flags. Headers, cookies, post data and bodies are never captured. When
// browser.network_capture is disabled the response says so with an empty list.
func (h *BrowserHandler) Network(c *gin.Context) {
	if !h.availability(c) {
		return
	}
	s, ok := h.session(c)
	if !ok {
		return
	}
	snap := s.NetworkRequests(livebrowser.NetworkQuery{
		ResourceType:  c.Query("resource_type"),
		Method:        c.Query("method"),
		State:         c.Query("state"),
		URLContains:   c.Query("contains"),
		SinceSequence: int64(intQuery(c, "since_sequence")),
		Limit:         intQuery(c, "limit"),
	})
	c.JSON(http.StatusOK, snap)
}

// Frame writes the current viewport as one JPEG.
func (h *BrowserHandler) Frame(c *gin.Context) {
	if !h.availability(c) {
		return
	}
	s, ok := h.session(c)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 20*time.Second)
	defer cancel()
	frame, at, err := s.Screenshot(ctx)
	if err != nil {
		h.fail(c, "frame", err)
		return
	}
	c.Header("Cache-Control", "no-store")
	c.Header("X-Frame-Captured-At", at.UTC().Format(time.RFC3339Nano))
	c.Data(http.StatusOK, "image/jpeg", frame)
}

// Stream writes viewport frames as multipart/x-mixed-replace, which a plain
// <img> renders as live video. Each viewer polls the capture cache, so several
// people watching one session cost one screenshot per frame window.
func (h *BrowserHandler) Stream(c *gin.Context) {
	if !h.availability(c) {
		return
	}
	s, ok := h.session(c)
	if !ok {
		return
	}
	fps := intQuery(c, "fps")
	if fps <= 0 || fps > 10 {
		fps = 4
	}
	interval := time.Second / time.Duration(fps)
	const boundary = "kestrelframe"

	c.Header("Content-Type", "multipart/x-mixed-replace; boundary="+boundary)
	c.Header("Cache-Control", "no-store")
	c.Header("Connection", "close")
	c.Status(http.StatusOK)
	c.Writer.Flush()

	ctx := c.Request.Context()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		frame, _, err := s.Screenshot(ctx)
		if err != nil {
			return
		}
		if _, err := fmt.Fprintf(c.Writer, "--%s\r\nContent-Type: image/jpeg\r\nContent-Length: %d\r\n\r\n", boundary, len(frame)); err != nil {
			return
		}
		if _, err := c.Writer.Write(frame); err != nil {
			return
		}
		if _, err := c.Writer.Write([]byte("\r\n")); err != nil {
			return
		}
		c.Writer.Flush()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// Control takes or releases the input lease. An operator take-over does not
// expire on its own; the operator hands control back explicitly.
func (h *BrowserHandler) Control(c *gin.Context) {
	if !h.availability(c) {
		return
	}
	s, ok := h.session(c)
	if !ok {
		return
	}
	var body struct {
		Controller string `json:"controller"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body: " + err.Error()})
		return
	}
	who := livebrowser.Controller(strings.ToLower(strings.TrimSpace(body.Controller)))
	if who == "" {
		who = livebrowser.ControllerOperator
	}
	status, err := s.TakeOver(who)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, status)
}

// Input applies one operator input event. Agent input goes through the MCP
// tool, so an operator holding the lease cannot be overridden by the agent.
func (h *BrowserHandler) Input(c *gin.Context) {
	if !h.availability(c) {
		return
	}
	s, ok := h.session(c)
	if !ok {
		return
	}
	var ev livebrowser.InputEvent
	if err := c.ShouldBindJSON(&ev); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body: " + err.Error()})
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 20*time.Second)
	defer cancel()
	if err := s.Act(ctx, livebrowser.ControllerOperator, ev); err != nil {
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "controller": s.Status().Controller})
}
