package handler

import (
	"net/http"
	"strings"

	"kestrel/internal/steering"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

// steeringWakeNote is the transient note pushed into a running TurnLoop when a
// new directive is enqueued. It carries no instruction of its own — the durable
// queue is the source of truth — so it survives nothing and only wakes the agent
// to pull and apply the directive at its next safe step.
const steeringWakeNote = "New live operator steering directives are queued for this run. Call check_steering_directives, then apply them: they can only narrow or prioritize your work, never widen scope or capabilities."

// SteerAgentRun records a live steering directive for a scan and, when a run is
// in progress with a bound Eino TurnLoop, wakes the agent so it pulls the
// directive at its next safe step. Unlike canceling a run, steering never stops
// it and never interrupts an in-flight tool. The directive is durable first, so
// an agent that is between steps (or a headless run) still sees it.
func (h *AgentHandler) SteerAgentRun(c *gin.Context) {
	var req struct {
		ConversationID string `json:"conversationId" binding:"required"`
		Kind           string `json:"kind"`
		Target         string `json:"target"`
		Text           string `json:"text"`
		Actor          string `json:"actor"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	conversationID := strings.TrimSpace(req.ConversationID)
	if !h.agentConversationAllowed(c, conversationID) {
		c.JSON(http.StatusForbidden, gin.H{"error": "access denied for this resource"})
		return
	}
	if h.db == nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "datastore unavailable"})
		return
	}

	directive := &steering.Directive{
		ConversationID: conversationID,
		Kind:           steering.Kind(req.Kind),
		Target:         req.Target,
		Text:           req.Text,
		Actor:          req.Actor,
	}
	if pid, err := h.db.GetConversationProjectID(conversationID); err == nil {
		directive.ProjectID = strings.TrimSpace(pid)
	}
	saved, err := h.db.EnqueueSteeringDirective(directive)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	signaled := false
	if h.tasks != nil {
		signaled = h.tasks.PushSteeringNote(conversationID, steeringWakeNote)
	}
	if h.logger != nil {
		h.logger.Info("run steered",
			zap.String("conversationId", conversationID),
			zap.String("kind", string(saved.Kind)),
			zap.String("directiveId", saved.ID),
			zap.Bool("signaled", signaled),
		)
	}

	c.JSON(http.StatusOK, gin.H{
		"status":         "steering_queued",
		"conversationId": conversationID,
		"directive":      saved,
		"signaled":       signaled,
		"message":        "Steering directive recorded; the agent will apply it at its next safe step.",
	})
}
