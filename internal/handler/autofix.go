package handler

import (
	"errors"
	"io"
	"net/http"
	"strings"

	"kestrel/internal/audit"
	"kestrel/internal/config"
	"kestrel/internal/database"
	"kestrel/internal/demoguard"
	"kestrel/internal/security"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

// AutofixHandler serves propose-only auto-fix proposal review records. Listing
// and reading are review operations; approve and reject only record a human
// decision and audit entry. Deciding a proposal never applies a patch to any
// source tree and never commits, pushes or merges anything. The handler is
// refused in hosted demo mode and when autofix is not enabled.
type AutofixHandler struct {
	db     *database.DB
	cfg    *config.Config
	audit  *audit.Service
	logger *zap.Logger
}

// NewAutofixHandler returns a handler over persisted fix proposals.
func NewAutofixHandler(db *database.DB, cfg *config.Config, logger *zap.Logger) *AutofixHandler {
	return &AutofixHandler{db: db, cfg: cfg, logger: logger}
}

// SetAudit attaches the audit service.
func (h *AutofixHandler) SetAudit(s *audit.Service) { h.audit = s }

func (h *AutofixHandler) available(c *gin.Context) bool {
	if h == nil || h.db == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "fix proposal store unavailable"})
		return false
	}
	if demoguard.Global().Enabled() {
		c.JSON(http.StatusForbidden, gin.H{"error": "auto-fix proposals are not available in the public demo", "demo": true})
		return false
	}
	if h.cfg == nil || !h.cfg.Autofix.Enabled {
		c.JSON(http.StatusForbidden, gin.H{"error": "autofix is not enabled in this configuration", "enabled": false})
		return false
	}
	return true
}

func fixProposalAccessFromContext(c *gin.Context) database.RBACListAccess {
	session, ok := security.CurrentSession(c)
	if !ok {
		return database.RBACListAccess{}
	}
	return database.RBACListAccess{UserID: session.UserID, Scope: session.Scope}
}

// List returns proposals newest first, optionally filtered by status and paged.
func (h *AutofixHandler) List(c *gin.Context) {
	if !h.available(c) {
		return
	}
	status := strings.ToLower(strings.TrimSpace(c.Query("status")))
	if status != "" && status != database.FixProposalStatusPending &&
		status != database.FixProposalStatusApproved && status != database.FixProposalStatusRejected {
		c.JSON(http.StatusBadRequest, gin.H{"error": "status must be pending, approved or rejected"})
		return
	}
	page, pageSize := auditPaginationFromQuery(c)
	access := fixProposalAccessFromContext(c)
	proposals, err := h.db.ListFixProposalsForAccess(c.Request.Context(), database.FixProposalFilter{
		Status: status,
		Limit:  pageSize,
		Offset: (page - 1) * pageSize,
	}, access)
	if err != nil {
		h.fail(c, "list fix proposals", err)
		return
	}
	total, err := h.db.CountFixProposalsForAccess(c.Request.Context(), status, access)
	if err != nil {
		h.fail(c, "count fix proposals", err)
		return
	}
	totalPages := (total + pageSize - 1) / pageSize
	c.JSON(http.StatusOK, gin.H{
		"enabled":       true,
		"proposal_only": true,
		"count":         len(proposals),
		"total":         total,
		"page":          page,
		"page_size":     pageSize,
		"total_pages":   totalPages,
		"proposals":     proposals,
	})
}

// Get returns one fix proposal by id.
func (h *AutofixHandler) Get(c *gin.Context) {
	if !h.available(c) {
		return
	}
	id := strings.TrimSpace(c.Param("id"))
	proposal, err := h.db.GetFixProposalForAccess(c.Request.Context(), id, fixProposalAccessFromContext(c))
	if err != nil {
		if errors.Is(err, database.ErrFixProposalNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "no fix proposal with id " + id})
			return
		}
		h.fail(c, "get fix proposal", err)
		return
	}
	c.JSON(http.StatusOK, proposal)
}

// Approve records an approval decision for a pending proposal. It does not
// apply the proposal or alter any source tree.
func (h *AutofixHandler) Approve(c *gin.Context) {
	h.decide(c, database.FixProposalStatusApproved)
}

// Reject records a rejection decision for a pending proposal.
func (h *AutofixHandler) Reject(c *gin.Context) {
	h.decide(c, database.FixProposalStatusRejected)
}

type fixProposalDecisionRequest struct {
	Reviewer string `json:"reviewer"`
	Comment  string `json:"comment"`
}

func (h *AutofixHandler) decide(c *gin.Context, decision string) {
	if !h.available(c) {
		return
	}
	id := strings.TrimSpace(c.Param("id"))
	var req fixProposalDecisionRequest
	if c.Request.Body != nil {
		if err := c.ShouldBindJSON(&req); err != nil && !errors.Is(err, io.EOF) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid decision payload"})
			return
		}
	}
	reviewer := strings.TrimSpace(req.Reviewer)
	if session, ok := security.CurrentSession(c); ok && strings.TrimSpace(session.Username) != "" {
		// Prefer the authenticated identity over a caller-supplied label.
		reviewer = strings.TrimSpace(session.Username)
	}
	if reviewer == "" {
		reviewer = "reviewer"
	}
	if len(reviewer) > 200 || len(req.Comment) > 2000 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "reviewer or comment exceeds the allowed length"})
		return
	}
	proposal, err := h.db.DecideFixProposalForAccess(c.Request.Context(), id, decision, reviewer, req.Comment, fixProposalAccessFromContext(c))
	if err != nil {
		switch {
		case errors.Is(err, database.ErrFixProposalNotFound):
			c.JSON(http.StatusNotFound, gin.H{"error": "no fix proposal with id " + id})
		case errors.Is(err, database.ErrFixProposalConflict):
			c.JSON(http.StatusConflict, gin.H{"error": "fix proposal has already been decided"})
		default:
			h.fail(c, "decide fix proposal", err)
		}
		return
	}
	if h.audit != nil {
		action := "approve"
		if decision == database.FixProposalStatusRejected {
			action = "reject"
		}
		h.audit.RecordOK(c, "fix_proposal", action,
			"fix proposal "+decision+" recorded (proposal only; nothing applied)",
			"fix_proposal", proposal.ID, map[string]interface{}{
				"status":              proposal.Status,
				"verification_status": proposal.VerificationStatus,
				"applied":             false,
				"source_tree_mutated": false,
			})
	}
	c.JSON(http.StatusOK, gin.H{
		"proposal":            proposal,
		"proposal_only":       true,
		"applied":             false,
		"source_tree_mutated": false,
	})
}

func (h *AutofixHandler) fail(c *gin.Context, what string, err error) {
	if h.logger != nil {
		h.logger.Error(what+" failed", zap.Error(err))
	}
	c.JSON(http.StatusInternalServerError, gin.H{"error": what + " failed"})
}
