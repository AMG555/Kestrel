// Package handler serves the live browser: session lifecycle, navigation, a
// text snapshot, input injection and the frame stream the console renders. The
// browser process itself is owned by internal/livebrowser; this handler only
// translates HTTP into session calls and reports availability honestly.
package handler

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"kestrel/internal/audit"
	"kestrel/internal/authsession"
	"kestrel/internal/database"
	"kestrel/internal/demoguard"
	"kestrel/internal/livebrowser"
	"kestrel/internal/security"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

// BrowserHandler serves the live browser API.
type BrowserHandler struct {
	manager            *livebrowser.Manager
	logger             *zap.Logger
	trafficStore       *database.TrafficStore
	toTraffic          bool
	authCaptureEnabled bool
	authSessionFile    string
	audit              *audit.Service
}

// NewBrowserHandler returns a handler over the manager. A nil or disabled
// manager is accepted: the API then reports the feature as unavailable instead
// of dereferencing anything.
func NewBrowserHandler(manager *livebrowser.Manager, logger *zap.Logger) *BrowserHandler {
	return &BrowserHandler{manager: manager, logger: logger}
}

// SetTrafficStore attaches the durable traffic log that NetworkExport may
// append captured browser metadata to.
func (h *BrowserHandler) SetTrafficStore(store *database.TrafficStore) {
	if h != nil {
		h.trafficStore = store
	}
}

// SetNetworkCaptureToTraffic enables the explicit browser-metadata export
// endpoint. It is off unless browser.network_capture_to_traffic is true.
func (h *BrowserHandler) SetNetworkCaptureToTraffic(enabled bool) {
	if h != nil {
		h.toTraffic = enabled
	}
}

// SetAudit attaches platform audit logging for successful exports.
func (h *BrowserHandler) SetAudit(s *audit.Service) {
	if h != nil {
		h.audit = s
	}
}

// SetAuthCapture enables authenticated browser capture. It is off unless
// browser.auth_capture_enabled is true; the saved session path still comes
// only from security.auth_session_file.
func (h *BrowserHandler) SetAuthCapture(enabled bool) {
	if h != nil {
		h.authCaptureEnabled = enabled
	}
}

// SetAuthSessionFile sets the configured saved cookie session file that
// authenticated capture may read. API requests never supply a path.
func (h *BrowserHandler) SetAuthSessionFile(path string) {
	if h != nil {
		h.authSessionFile = strings.TrimSpace(path)
	}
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

// requireTrafficExportAccess enforces that the optional traffic export uses
// audit:write with all scope. The traffic log is process-global with no
// per-user ownership, so a mixed-scope principal whose audit:write is only
// assigned/own cannot write to it even when browser:control has all scope.
func requireTrafficExportAccess(c *gin.Context) bool {
	session, ok := security.CurrentSession(c)
	if !ok || !session.Permissions["audit:write"] || session.ScopeFor("audit:write") != database.RBACScopeAll {
		c.JSON(http.StatusForbidden, gin.H{
			"error":      "insufficient permissions",
			"permission": "audit:write",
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
		switch {
		case errors.Is(err, livebrowser.ErrUnavailable):
			status = http.StatusServiceUnavailable
		case isBrowserNavigationRefusal(err):
			status = http.StatusBadRequest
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
		if isBrowserNavigationRefusal(err) {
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

// NetworkExport copies bounded captured request metadata for one session into
// the durable traffic log with source "browser". It is default-off: the
// endpoint refuses unless browser.network_capture_to_traffic is true and the
// session itself captures network metadata. No headers, cookies or bodies are
// stored, only the metadata the capture already retained; pending entries and
// non-http(s) URLs are reported as skipped rather than silently dropped.
func (h *BrowserHandler) NetworkExport(c *gin.Context) {
	if !requireTrafficExportAccess(c) {
		return
	}
	if demoguard.Global().Enabled() {
		c.JSON(http.StatusForbidden, gin.H{"error": "browser network export is unavailable in hosted demo mode", "demo": true})
		return
	}
	if !h.availability(c) {
		return
	}
	if h == nil || !h.toTraffic {
		c.JSON(http.StatusForbidden, gin.H{
			"error":   "browser network export is not enabled in this configuration",
			"enabled": false,
		})
		return
	}
	if h.trafficStore == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "traffic store unavailable"})
		return
	}
	s, ok := h.session(c)
	if !ok {
		return
	}
	if !s.NetworkEnabled() {
		c.JSON(http.StatusForbidden, gin.H{
			"error":   "browser network capture is disabled (set browser.network_capture: true)",
			"enabled": false,
		})
		return
	}
	var body struct {
		SinceSequence int64  `json:"since_sequence"`
		Limit         int    `json:"limit"`
		ResourceType  string `json:"resource_type"`
		Method        string `json:"method"`
		State         string `json:"state"`
		Contains      string `json:"contains"`
	}
	if err := c.ShouldBindJSON(&body); err != nil && err != io.EOF {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body: " + err.Error()})
		return
	}
	if strings.EqualFold(strings.TrimSpace(body.State), livebrowser.NetworkStatePending) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "pending network entries cannot be exported; wait until they complete or fail"})
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 10*time.Second)
	defer cancel()
	result, err := livebrowser.ExportNetworkToTraffic(ctx, s, livebrowser.NetworkQuery{
		ResourceType:  body.ResourceType,
		Method:        body.Method,
		State:         body.State,
		URLContains:   body.Contains,
		SinceSequence: body.SinceSequence,
		Limit:         body.Limit,
	}, h.trafficStore, time.Now().UTC())
	if err != nil {
		h.fail(c, "network export", err)
		return
	}
	if h.audit != nil {
		h.audit.RecordOK(c, "browser", "export_network", "exported captured browser request metadata to traffic log", "browser_session", s.ID, map[string]interface{}{
			"source":          result.Source,
			"ingested":        result.Ingested,
			"skipped_pending": result.SkippedPending,
			"skipped_scheme":  result.SkippedScheme,
			"latest_sequence": result.LatestSequence,
			"next_sequence":   result.NextSequence,
		})
	}
	c.JSON(http.StatusOK, map[string]interface{}{
		"session_id":      result.SessionID,
		"source":          result.Source,
		"ingested":        result.Ingested,
		"skipped_pending": result.SkippedPending,
		"skipped_scheme":  result.SkippedScheme,
		"matched":         result.Matched,
		"truncated":       result.Truncated,
		"latest_sequence": result.LatestSequence,
		"next_sequence":   result.NextSequence,
		"ids":             result.IDs,
		"note":            "Metadata-only observations from the browser capture; no headers, cookies or bodies were captured or stored.",
	})
}

// authCaptureGate checks demo refusal, browser availability, the default-off
// auth capture flag and the configured session file. It writes the error
// response and returns false when the feature cannot be used.
func (h *BrowserHandler) authCaptureGate(c *gin.Context) bool {
	if demoguard.Global().Enabled() {
		c.JSON(http.StatusForbidden, gin.H{"error": "authenticated browser capture is unavailable in hosted demo mode", "demo": true})
		return false
	}
	if !h.availability(c) {
		return false
	}
	if h == nil || !h.authCaptureEnabled {
		c.JSON(http.StatusForbidden, gin.H{
			"error":   "authenticated browser capture is not enabled in this configuration",
			"enabled": false,
		})
		return false
	}
	if strings.TrimSpace(h.authSessionFile) == "" {
		c.JSON(http.StatusForbidden, gin.H{
			"error":   "authenticated browser capture requires security.auth_session_file",
			"enabled": false,
		})
		return false
	}
	return true
}

// loadConfiguredAuthSession reads the operator-configured saved cookie session
// fresh on each call. No request parameter can choose or override the path.
func (h *BrowserHandler) loadConfiguredAuthSession(c *gin.Context) (*authsession.Session, bool) {
	sess, err := authsession.Load(strings.TrimSpace(h.authSessionFile))
	if err != nil {
		if h.logger != nil {
			h.logger.Warn("saved authentication session is unavailable", zap.Error(err))
		}
		c.JSON(http.StatusBadRequest, gin.H{
			"error": "saved authentication session is unavailable or invalid (check security.auth_session_file)",
		})
		return nil, false
	}
	return sess, true
}

func isBrowserNavigationRefusal(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, livebrowser.ErrOutOfScope) ||
		errors.Is(err, livebrowser.ErrUnsafeTarget) ||
		errors.Is(err, livebrowser.ErrEgressBlocked) ||
		errors.Is(err, livebrowser.ErrScopeUnavailable) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "refusing") || strings.Contains(msg, "not http or https") ||
		strings.Contains(msg, "url is empty") || strings.Contains(msg, "url has no host") ||
		strings.Contains(msg, "private address") || strings.Contains(msg, "parse url") ||
		strings.Contains(msg, "resolve host") || strings.Contains(msg, "did not resolve")
}

// AuthCapture performs one turnkey authenticated browser capture: create a
// throwaway session, inject the cookies from security.auth_session_file,
// navigate, snapshot, optionally export metadata-only network observations and
// close the session again on every path. Exporting requires the existing
// browser.network_capture + browser.network_capture_to_traffic flags and the
// audit:write permission. Cookie values are never returned or audited.
func (h *BrowserHandler) AuthCapture(c *gin.Context) {
	if !h.authCaptureGate(c) {
		return
	}
	var body struct {
		URL            string `json:"url"`
		ConversationID string `json:"conversation_id"`
		Export         bool   `json:"export"`
	}
	if err := c.ShouldBindJSON(&body); err != nil && !errors.Is(err, io.EOF) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body: " + err.Error()})
		return
	}
	if strings.TrimSpace(body.URL) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "url is required"})
		return
	}
	if body.Export {
		if !requireTrafficExportAccess(c) {
			return
		}
		if !h.toTraffic {
			c.JSON(http.StatusForbidden, gin.H{
				"error":   "browser network export is not enabled in this configuration",
				"enabled": false,
			})
			return
		}
		if h.trafficStore == nil {
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": "traffic store unavailable"})
			return
		}
		if !h.manager.NetworkCaptureEnabled() {
			c.JSON(http.StatusForbidden, gin.H{
				"error":   "browser network capture is disabled (set browser.network_capture: true)",
				"enabled": false,
			})
			return
		}
	}
	sess, ok := h.loadConfiguredAuthSession(c)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 90*time.Second)
	defer cancel()
	result, err := livebrowser.CaptureAuthenticated(ctx, h.manager, livebrowser.AuthCaptureRequest{
		URL:            strings.TrimSpace(body.URL),
		ConversationID: strings.TrimSpace(body.ConversationID),
		AuthSession:    sess,
		Export:         body.Export,
		Store:          h.trafficStore,
		Now:            time.Now().UTC(),
	})
	if err != nil {
		switch {
		case errors.Is(err, livebrowser.ErrAuthSessionInvalid):
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		case isBrowserNavigationRefusal(err):
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		case errors.Is(err, livebrowser.ErrUnavailable):
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": err.Error()})
		default:
			h.fail(c, "auth capture", err)
		}
		return
	}
	if h.audit != nil {
		details := map[string]interface{}{
			"source":          "authenticated_capture",
			"login_host":      result.Auth.LoginHost,
			"injected":        result.Auth.Injected,
			"skipped_expired": result.Auth.SkippedExpired,
			"session_closed":  result.SessionClosed,
		}
		if result.Export != nil {
			details["exported"] = result.Export.Ingested
			details["skipped_pending"] = result.Export.SkippedPending
			details["skipped_scheme"] = result.Export.SkippedScheme
		}
		h.audit.RecordOK(c, "browser", "auth_capture", "ran one-shot authenticated browser capture", "browser_session", result.SessionID, details)
	}
	c.JSON(http.StatusOK, result)
}

// AuthSession injects the configured saved cookies into an existing live
// session so an operator or agent can continue interactive post-login browsing.
// It returns the same value-free summary as a one-shot capture and never
// navigates by itself.
func (h *BrowserHandler) AuthSession(c *gin.Context) {
	if !h.authCaptureGate(c) {
		return
	}
	s, ok := h.session(c)
	if !ok {
		return
	}
	sess, ok := h.loadConfiguredAuthSession(c)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 15*time.Second)
	defer cancel()
	result, err := s.InjectAuthCookies(ctx, sess, time.Now().UTC())
	if err != nil {
		if errors.Is(err, livebrowser.ErrAuthSessionInvalid) {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		h.fail(c, "auth session", err)
		return
	}
	if h.audit != nil {
		h.audit.RecordOK(c, "browser", "auth_session", "injected saved authentication session into live browser session", "browser_session", s.ID, map[string]interface{}{
			"login_host":      result.LoginHost,
			"injected":        result.Injected,
			"skipped_expired": result.SkippedExpired,
		})
	}
	c.JSON(http.StatusOK, result)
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
