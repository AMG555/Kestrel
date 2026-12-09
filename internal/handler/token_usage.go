package handler

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"kestrel/internal/database"
	"kestrel/internal/pricing"
	"kestrel/internal/security"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

// tokenUsageStatsResponse is the token-usage payload with an optional cost
// estimate appended. Cost is composed here rather than stored on the database
// stats type so the data layer stays pricing-agnostic.
type tokenUsageStatsResponse struct {
	*database.ModelTokenUsageStats
	Cost *pricing.Estimate `json:"cost,omitempty"`
}

// GetTokenUsageStats returns model token usage aggregates for dashboard views.
func (h *ConversationHandler) GetTokenUsageStats(c *gin.Context) {
	filter := tokenUsageFilterFromQuery(c)
	if session, ok := security.CurrentSession(c); ok {
		filter.Access = database.RBACListAccess{UserID: session.UserID, Scope: session.Scope}
	}
	stats, err := h.db.GetModelTokenUsageStats(filter)
	if err != nil {
		h.logger.Error("failed to get token usage statistics", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, tokenUsageStatsResponse{ModelTokenUsageStats: stats, Cost: h.estimateCost(filter)})
}

// GetConversationTokenUsageStats returns token usage scoped to one conversation.
func (h *ConversationHandler) GetConversationTokenUsageStats(c *gin.Context) {
	filter := tokenUsageFilterFromQuery(c)
	filter.ConversationID = strings.TrimSpace(c.Param("id"))
	if session, ok := security.CurrentSession(c); ok {
		filter.Access = database.RBACListAccess{UserID: session.UserID, Scope: session.Scope}
	}
	stats, err := h.db.GetModelTokenUsageStats(filter)
	if err != nil {
		h.logger.Error("failed to get conversation token usage statistics", zap.Error(err), zap.String("conversationId", filter.ConversationID))
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, tokenUsageStatsResponse{ModelTokenUsageStats: stats, Cost: h.estimateCost(filter)})
}

// estimateCost prices the run's recorded usage. It returns nil when pricing is
// disabled or the usage cannot be read, so a cost failure never breaks the
// token statistics themselves. Unpriced models are reported, not guessed.
func (h *ConversationHandler) estimateCost(filter database.ModelTokenUsageFilter) *pricing.Estimate {
	if !h.pricing.Enabled {
		return nil
	}
	totals, err := h.db.ModelTokenUsageByModelTotals(filter)
	if err != nil {
		h.logger.Warn("failed to load per-model usage for cost estimate", zap.Error(err))
		return nil
	}
	if len(totals) == 0 {
		return nil
	}
	rows := make([]pricing.Row, 0, len(totals))
	for _, t := range totals {
		rows = append(rows, pricing.Row{
			Model:            t.Key,
			PromptTokens:     t.PromptTokens,
			CompletionTokens: t.CompletionTokens,
			CachedTokens:     t.CachedTokens,
		})
	}
	est := h.pricing.Estimate(rows)
	return &est
}

func tokenUsageFilterFromQuery(c *gin.Context) database.ModelTokenUsageFilter {
	days, _ := strconv.Atoi(strings.TrimSpace(c.DefaultQuery("days", "7")))
	if days <= 0 {
		days = 7
	}
	if days > 365 {
		days = 365
	}
	limit, _ := strconv.Atoi(strings.TrimSpace(c.DefaultQuery("limit", "10")))
	if limit <= 0 {
		limit = 10
	}
	if limit > 500 {
		limit = 500
	}
	filter := database.ModelTokenUsageFilter{
		ConversationID: strings.TrimSpace(c.Query("conversation_id")),
		ProjectID:      strings.TrimSpace(c.Query("project_id")),
		Days:           days,
		Limit:          limit,
	}
	if since := parseTokenUsageQueryTime(c.Query("since")); !since.IsZero() {
		filter.Since = since
	} else if days > 0 {
		now := time.Now()
		start := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location()).AddDate(0, 0, -(days - 1))
		filter.Since = start
	}
	if until := parseTokenUsageQueryTime(c.Query("until")); !until.IsZero() {
		filter.Until = until
	}
	return filter
}

func parseTokenUsageQueryTime(raw string) time.Time {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02"} {
		if t, err := time.Parse(layout, raw); err == nil {
			return t
		}
	}
	return time.Time{}
}
