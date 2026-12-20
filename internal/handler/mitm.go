package handler

import (
	"net/http"

	"kestrel/internal/config"
	"kestrel/internal/demoguard"
	"kestrel/internal/mitm"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

// MITMHandler serves the operator-facing status and public CA certificate for
// the optional local MITM proxy. It never returns the CA private key or any
// captured credential: captured exchanges live in the traffic store and are
// read through the existing /api/traffic endpoints with source=mitm. The
// handler refuses in hosted demo mode even if a route is reached.
type MITMHandler struct {
	server *mitm.Server
	cfg    *config.Config
	logger *zap.Logger
}

// NewMITMHandler returns a handler over an optional local proxy server.
func NewMITMHandler(server *mitm.Server, cfg *config.Config, logger *zap.Logger) *MITMHandler {
	return &MITMHandler{server: server, cfg: cfg, logger: logger}
}

type mitmStatusResponse struct {
	Enabled bool `json:"enabled"`
	mitm.Status
}

func (h *MITMHandler) demoRefused(c *gin.Context) bool {
	if demoguard.Global().Enabled() {
		c.JSON(http.StatusForbidden, gin.H{
			"error": "local MITM proxy is not available in the public demo",
			"demo":  true,
		})
		return true
	}
	return false
}

func (h *MITMHandler) enabled() bool {
	return h != nil && h.cfg != nil && h.cfg.MITM.Enabled && h.server != nil
}

// Status reports whether the proxy is enabled and its safe runtime counters.
// It never includes CA key material.
func (h *MITMHandler) Status(c *gin.Context) {
	if h.demoRefused(c) {
		return
	}
	enabled := h.enabled()
	if !enabled {
		c.JSON(http.StatusOK, mitmStatusResponse{Enabled: false})
		return
	}
	c.JSON(http.StatusOK, mitmStatusResponse{Enabled: true, Status: h.server.Status()})
}

// CA serves the public root CA certificate PEM for a client configured to use
// this local proxy. The private key file is never served here.
func (h *MITMHandler) CA(c *gin.Context) {
	if h.demoRefused(c) {
		return
	}
	if !h.enabled() {
		c.JSON(http.StatusForbidden, gin.H{
			"error":   "mitm proxy is not enabled in this configuration",
			"enabled": false,
		})
		return
	}
	pem := h.server.CertPEM()
	if len(pem) == 0 {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "mitm CA certificate is unavailable"})
		return
	}
	c.Header("Cache-Control", "no-store")
	c.Header("Content-Disposition", `attachment; filename="kestrel-mitm-ca.crt"`)
	c.Data(http.StatusOK, "application/x-pem-file", pem)
}
