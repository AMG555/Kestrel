// Package handler serves the recorded outbound HTTP traffic log: list, read,
// delete, clear, replay and HAR export over the traffic store. The log itself
// is produced by internal/traffic; this handler only reads it and, for a replay,
// asks the traffic package to re-issue a recorded request.
package handler

import (
	"net/http"
	"strconv"
	"strings"

	"kestrel/internal/database"
	"kestrel/internal/traffic"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

// TrafficHandler serves the recorded outbound HTTP traffic API.
type TrafficHandler struct {
	store   *database.TrafficStore
	enabled bool
	logger  *zap.Logger
}

// NewTrafficHandler returns a traffic handler over the given store. The store is
// always present (it is also the destination of the recorder), so a disabled
// recorder simply lists nothing; enabled reports whether capture is on so a
// caller can explain an empty log.
func NewTrafficHandler(store *database.TrafficStore, enabled bool, logger *zap.Logger) *TrafficHandler {
	return &TrafficHandler{store: store, enabled: enabled, logger: logger}
}

func (h *TrafficHandler) available(c *gin.Context) bool {
	if h == nil || h.store == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "traffic store unavailable"})
		return false
	}
	return true
}

// List returns recorded exchanges matching the query filter, newest first.
func (h *TrafficHandler) List(c *gin.Context) {
	if !h.available(c) {
		return
	}
	filter := traffic.Filter{
		Host:         c.Query("host"),
		Method:       c.Query("method"),
		Source:       c.Query("source"),
		URLContains:  c.Query("url_contains"),
		BodyContains: c.Query("body_contains"),
		Limit:        intQuery(c, "limit"),
		Offset:       intQuery(c, "offset"),
	}
	if s := strings.TrimSpace(c.Query("status")); s != "" {
		if n, err := strconv.Atoi(s); err == nil {
			filter.Status = n
		}
	}
	exchanges, err := h.store.List(c.Request.Context(), filter)
	if err != nil {
		h.fail(c, "list traffic", err)
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"enabled":   h.enabled,
		"count":     len(exchanges),
		"exchanges": exchanges,
	})
}

// Get returns one recorded exchange by id.
func (h *TrafficHandler) Get(c *gin.Context) {
	if !h.available(c) {
		return
	}
	id := strings.TrimSpace(c.Param("id"))
	ex, ok, err := h.store.Get(c.Request.Context(), id)
	if err != nil {
		h.fail(c, "get traffic", err)
		return
	}
	if !ok {
		c.JSON(http.StatusNotFound, gin.H{"error": "no recorded exchange with id " + id})
		return
	}
	c.JSON(http.StatusOK, ex)
}

// Delete removes one recorded exchange.
func (h *TrafficHandler) Delete(c *gin.Context) {
	if !h.available(c) {
		return
	}
	id := strings.TrimSpace(c.Param("id"))
	ok, err := h.store.Delete(c.Request.Context(), id)
	if err != nil {
		h.fail(c, "delete traffic", err)
		return
	}
	if !ok {
		c.JSON(http.StatusNotFound, gin.H{"error": "no recorded exchange with id " + id})
		return
	}
	c.JSON(http.StatusOK, gin.H{"deleted": id})
}

// Clear removes every recorded exchange.
func (h *TrafficHandler) Clear(c *gin.Context) {
	if !h.available(c) {
		return
	}
	n, err := h.store.Clear(c.Request.Context())
	if err != nil {
		h.fail(c, "clear traffic", err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"cleared": n})
}

// Replay re-issues one recorded request and returns the new exchange.
func (h *TrafficHandler) Replay(c *gin.Context) {
	if !h.available(c) {
		return
	}
	id := strings.TrimSpace(c.Param("id"))
	ex, ok, err := h.store.Get(c.Request.Context(), id)
	if err != nil {
		h.fail(c, "get traffic for replay", err)
		return
	}
	if !ok {
		c.JSON(http.StatusNotFound, gin.H{"error": "no recorded exchange with id " + id})
		return
	}
	replayed, replayErr := traffic.Replay(c.Request.Context(), h.store, ex, nil, "replay")
	if replayErr != nil {
		// The replay attempt is itself recorded; report it as data, not a 500,
		// so the caller sees why (an unreachable target, a refused connection).
		c.JSON(http.StatusBadGateway, gin.H{"error": replayErr.Error(), "exchange": replayed})
		return
	}
	c.JSON(http.StatusOK, replayed)
}

// Export renders the filtered exchanges as a HAR 1.2 download.
func (h *TrafficHandler) Export(c *gin.Context) {
	if !h.available(c) {
		return
	}
	filter := traffic.Filter{
		Host:        c.Query("host"),
		Method:      c.Query("method"),
		URLContains: c.Query("url_contains"),
		Source:      c.Query("source"),
		Limit:       intQuery(c, "limit"),
	}
	if filter.Limit <= 0 || filter.Limit > 1000 {
		filter.Limit = 1000
	}
	exchanges, err := h.store.List(c.Request.Context(), filter)
	if err != nil {
		h.fail(c, "export traffic", err)
		return
	}
	raw, err := traffic.ToHAR(exchanges, "kestrel")
	if err != nil {
		h.fail(c, "render HAR", err)
		return
	}
	c.Header("Content-Disposition", `attachment; filename="kestrel-traffic.har"`)
	c.Data(http.StatusOK, "application/json; charset=utf-8", raw)
}

func (h *TrafficHandler) fail(c *gin.Context, what string, err error) {
	if h.logger != nil {
		h.logger.Error(what+" failed", zap.Error(err))
	}
	c.JSON(http.StatusInternalServerError, gin.H{"error": what + " failed: " + err.Error()})
}

func intQuery(c *gin.Context, key string) int {
	s := strings.TrimSpace(c.Query(key))
	if s == "" {
		return 0
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0
	}
	return n
}
