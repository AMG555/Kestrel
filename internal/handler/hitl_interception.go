package handler

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"kestrel/internal/config"
	"kestrel/internal/database"
	"kestrel/internal/demoguard"
	"kestrel/internal/interception"
	"kestrel/internal/security"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"go.uber.org/zap"
)

// CreateInterceptedInterrupt records a terminal policy decision without
// creating an in-memory wait channel. The row carries the same payload and
// approval metadata as a human interrupt plus decided_by provenance, so the
// existing HITL log views and filters show who or what decided the call.
func (m *HITLManager) CreateInterceptedInterrupt(conversationID, assistantMessageID, mode, toolName, toolCallID, payload, reviewer, decision, comment, decidedBy string) (*pendingInterrupt, error) {
	now := time.Now()
	id := "hitl_" + strings.ReplaceAll(uuid.New().String(), "-", "")
	reviewer = normalizeHitlReviewer(reviewer)
	decision = strings.ToLower(strings.TrimSpace(decision))
	if decision != "approve" && decision != "reject" {
		return nil, errInvalidInterceptionDecision
	}
	decidedBy = normalizeHitlDecidedBy(decidedBy)
	comment = strings.TrimSpace(comment)
	if _, err := m.db.Exec(`INSERT INTO hitl_interrupts
		(id, conversation_id, message_id, mode, tool_name, tool_call_id, payload, status, reviewer, decision, decision_comment, decided_by, created_at, decided_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, 'decided', ?, ?, ?, ?, ?, ?)`,
		id, conversationID, assistantMessageID, mode, toolName, toolCallID, payload, reviewer, decision, comment, decidedBy, now, now); err != nil {
		return nil, err
	}
	_ = m.ensureConversationHITLModePersisted(conversationID, mode)
	return &pendingInterrupt{
		ConversationID: conversationID,
		InterruptID:    id,
		Mode:           normalizeHitlMode(mode),
		ToolName:       toolName,
		ToolCallID:     toolCallID,
	}, nil
}

type invalidInterceptionDecisionError struct{}

func (invalidInterceptionDecisionError) Error() string {
	return "interception decision must be approve or reject"
}

var errInvalidInterceptionDecision error = invalidInterceptionDecisionError{}

// interceptionOutcome is one automatic decision produced by the opt-in policy
// layer. An approval only skips a human prompt that HITL already required; a
// denial rejects the call with the same rejection semantics as a human reject.
type interceptionOutcome struct {
	Decision  string
	Reason    string
	DecidedBy string
}

func (h *AgentHandler) interceptionConfigured() bool {
	return h != nil && h.config != nil && h.config.Interception.Enabled
}

func (h *AgentHandler) compileInterceptionPolicy() (*interception.Policy, error) {
	cfg := interception.Config{}
	if h != nil && h.config != nil {
		cfg = h.config.Interception
	}
	return interception.Compile(cfg)
}

// hitlArgumentsForPolicy returns the tool arguments as a JSON string from the
// HITL payload without mutating the payload.
func hitlArgumentsForPolicy(payload map[string]interface{}) string {
	if payload == nil {
		return ""
	}
	if raw, ok := payload["arguments"].(string); ok {
		if strings.TrimSpace(raw) != "" {
			return raw
		}
	}
	if obj, ok := payload["argumentsObj"]; ok && obj != nil {
		if b, err := json.Marshal(obj); err == nil {
			return string(b)
		}
	}
	if raw, ok := payload["arguments"]; ok && raw != nil {
		if b, err := json.Marshal(raw); err == nil {
			return string(b)
		}
	}
	return ""
}

// evaluateHitlInterception applies the configured policy to a call that
// already required approval. It returns nil when no rule, scope gate or turbo
// exception decides the call, so the normal human/audit-agent flow continues.
func (h *AgentHandler) evaluateHitlInterception(conversationID, toolName, arguments string) *interceptionOutcome {
	if !h.interceptionConfigured() {
		return nil
	}
	policy, err := h.compileInterceptionPolicy()
	if err != nil {
		if h.logger != nil {
			h.logger.Warn("interception policy failed to compile; failing closed", zap.Error(err))
		}
		return &interceptionOutcome{
			Decision:  "reject",
			Reason:    "interception policy is invalid; the call was refused fail-closed",
			DecidedBy: "rule:policy_invalid",
		}
	}
	// Evaluate scans all rules: deny always takes precedence over allow.
	decision := policy.Evaluate(toolName, arguments)
	if decision.Action == interception.ActionDeny {
		return &interceptionOutcome{
			Decision:  "reject",
			Reason:    decision.Reason,
			DecidedBy: decision.DecidedBy,
		}
	}
	// The project scope gate runs before any allow rule or turbo exception so
	// an out-of-scope target is never approved by policy.
	if outcome := h.evaluateHitlScopeGate(conversationID, arguments); outcome != nil {
		return outcome
	}
	if decision.Action == interception.ActionAllow {
		return &interceptionOutcome{
			Decision:  "approve",
			Reason:    decision.Reason,
			DecidedBy: decision.DecidedBy,
		}
	}
	if policy.TurboEnabled() && !interception.IsDangerousTool(toolName) {
		state, stateErr := h.db.GetHitlTurboState(conversationID, time.Now())
		if stateErr != nil {
			// A failed lookup must never auto-approve; fall back to asking a human.
			if h.logger != nil {
				h.logger.Warn("load HITL turbo state failed; continuing with human approval", zap.Error(stateErr))
			}
			return nil
		}
		if state != nil && state.Effective {
			return &interceptionOutcome{
				Decision:  "approve",
				Reason:    "turbo approval is active for this task",
				DecidedBy: interception.TurboDecidedBy,
			}
		}
	}
	return nil
}

// evaluateHitlScopeGate enforces the per-project target-scope gate when it is
// enabled for the project bound to the conversation. A gate lookup error or a
// missing/malformed project scope refuses the call fail-closed.
func (h *AgentHandler) evaluateHitlScopeGate(conversationID, arguments string) *interceptionOutcome {
	if h == nil || h.db == nil {
		return nil
	}
	projectID, err := h.db.GetConversationProjectID(conversationID)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "not found") {
			return nil
		}
		return &interceptionOutcome{
			Decision:  "reject",
			Reason:    "scope gate unavailable; the call was refused fail-closed",
			DecidedBy: interception.ScopeGateDecidedBy,
		}
	}
	if strings.TrimSpace(projectID) == "" {
		return nil
	}
	gate, err := h.db.GetProjectScopeGate(projectID)
	if err != nil {
		return &interceptionOutcome{
			Decision:  "reject",
			Reason:    "scope gate unavailable; the call was refused fail-closed",
			DecidedBy: interception.ScopeGateDecidedBy,
		}
	}
	if gate == nil || !gate.Enabled {
		return nil
	}
	project, err := h.db.GetProject(projectID)
	if err != nil {
		return &interceptionOutcome{
			Decision:  "reject",
			Reason:    "scope gate refused the call: project scope is unavailable",
			DecidedBy: interception.ScopeGateDecidedBy,
		}
	}
	result := interception.CheckScope(project.ScopeJSON, arguments)
	if !result.Allowed {
		return &interceptionOutcome{
			Decision:  "reject",
			Reason:    result.Reason,
			DecidedBy: interception.ScopeGateDecidedBy,
		}
	}
	return nil
}

// interceptionAvailable centralizes the fail-closed checks shared by the
// interception control endpoints: unavailable storage, hosted demo refusal and
// the master configuration switch. It writes the error response itself.
func (h *AgentHandler) interceptionAvailable(c *gin.Context) bool {
	if h == nil || h.db == nil || h.hitlManager == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "HITL service unavailable"})
		return false
	}
	if demoguard.Global().Enabled() {
		c.JSON(http.StatusForbidden, gin.H{"error": "interception controls are not available in the public demo", "demo": true})
		return false
	}
	if !h.interceptionConfigured() {
		c.JSON(http.StatusForbidden, gin.H{"error": "interception is not enabled in this configuration", "enabled": false})
		return false
	}
	return true
}

func hitlSessionActor(c *gin.Context) string {
	session, ok := security.CurrentSession(c)
	if !ok {
		return "unknown"
	}
	if username := strings.TrimSpace(session.Username); username != "" {
		return username
	}
	return strings.TrimSpace(session.UserID)
}

func hitlTurboResponse(conversationID string, state *database.HitlTurboState, policy *interception.Policy) gin.H {
	turboEnabled := policy != nil && policy.TurboEnabled()
	resp := gin.H{
		"conversationId":    conversationID,
		"turboEnabled":      turboEnabled,
		"enabled":           false,
		"effective":         false,
		"ttlSeconds":        0,
		"defaultTtlSeconds": policy.TurboDefaultTTLSeconds(),
		"maxTtlSeconds":     policy.TurboMaxTTLSeconds(),
	}
	if state != nil {
		resp["enabled"] = state.Enabled
		resp["effective"] = state.Enabled && state.Effective && turboEnabled
		resp["ttlSeconds"] = state.TTLSeconds
		if state.ActivatedBy != "" {
			resp["activatedBy"] = state.ActivatedBy
		}
		if state.ActivatedAt != nil {
			resp["activatedAt"] = state.ActivatedAt
		}
		if state.ExpiresAt != nil {
			resp["expiresAt"] = state.ExpiresAt
		}
		if !state.UpdatedAt.IsZero() {
			resp["updatedAt"] = state.UpdatedAt
		}
	}
	return resp
}

// GetHITLTurbo GET /api/hitl/turbo?conversationId=... reports the persisted
// per-conversation turbo toggle, its effective state at read time and the
// configured TTL bounds. It is refused when interception is disabled.
func (h *AgentHandler) GetHITLTurbo(c *gin.Context) {
	if !h.interceptionAvailable(c) {
		return
	}
	conversationID := strings.TrimSpace(c.Query("conversationId"))
	if conversationID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "conversationId is required"})
		return
	}
	if !h.hitlConversationAllowed(c, conversationID) {
		c.JSON(http.StatusForbidden, gin.H{"error": "access denied for this resource"})
		return
	}
	if _, err := h.db.GetConversationLite(conversationID); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "conversation not found"})
		return
	}
	policy, err := h.compileInterceptionPolicy()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "interception policy is unavailable"})
		return
	}
	state, err := h.db.GetHitlTurboState(conversationID, time.Now())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, hitlTurboResponse(conversationID, state, policy))
}

type hitlTurboRequest struct {
	ConversationID string `json:"conversationId" binding:"required"`
	Enabled        *bool  `json:"enabled" binding:"required"`
	TTLSeconds     int    `json:"ttlSeconds"`
}

// UpdateHITLTurbo PUT /api/hitl/turbo flips the per-conversation turbo toggle.
// Enabling requires turbo to be enabled in configuration and the requested TTL
// must fit within the configured/default bounds; the flip is recorded in the
// platform audit log with the actor and expiry.
func (h *AgentHandler) UpdateHITLTurbo(c *gin.Context) {
	if !h.interceptionAvailable(c) {
		return
	}
	var req hitlTurboRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	conversationID := strings.TrimSpace(req.ConversationID)
	if conversationID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "conversationId is required"})
		return
	}
	if !h.hitlConversationAllowed(c, conversationID) {
		c.JSON(http.StatusForbidden, gin.H{"error": "access denied for this resource"})
		return
	}
	if _, err := h.db.GetConversationLite(conversationID); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "conversation not found"})
		return
	}
	policy, err := h.compileInterceptionPolicy()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "interception policy is unavailable"})
		return
	}
	if !policy.TurboEnabled() {
		c.JSON(http.StatusForbidden, gin.H{"error": "turbo approval is not enabled in this configuration", "turboEnabled": false})
		return
	}
	enabled := req.Enabled != nil && *req.Enabled
	ttl := 0
	if enabled {
		ttl, err = interception.NormalizeTurboTTL(req.TTLSeconds, policy.TurboDefaultTTLSeconds(), policy.TurboMaxTTLSeconds())
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
	}
	state, err := h.db.SetHitlTurboState(conversationID, enabled, ttl, hitlSessionActor(c), time.Now())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	resp := hitlTurboResponse(conversationID, state, policy)
	if h.audit != nil {
		h.audit.RecordOK(c, "hitl", "turbo_toggle", "HITL per-task turbo approval toggled", "conversation", conversationID, map[string]interface{}{
			"enabled":     resp["enabled"],
			"effective":   resp["effective"],
			"ttlSeconds":  resp["ttlSeconds"],
			"expiresAt":   resp["expiresAt"],
			"configured":  policy.TurboEnabled(),
			"maxTtlBound": policy.TurboMaxTTLSeconds(),
		})
	}
	c.JSON(http.StatusOK, resp)
}

// SetInterceptionConfig wires the shared runtime config into the project
// handler so scope-gate controls fail closed unless interception is enabled.
func (h *ProjectHandler) SetInterceptionConfig(cfg *config.Config) {
	h.config = cfg
}

func (h *ProjectHandler) scopeGateAvailable(c *gin.Context) bool {
	if h == nil || h.db == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "project store unavailable"})
		return false
	}
	if demoguard.Global().Enabled() {
		c.JSON(http.StatusForbidden, gin.H{"error": "interception controls are not available in the public demo", "demo": true})
		return false
	}
	if h.config == nil || !h.config.Interception.Enabled {
		c.JSON(http.StatusForbidden, gin.H{"error": "interception is not enabled in this configuration", "enabled": false})
		return false
	}
	return true
}

func (h *ProjectHandler) scopeGateProject(c *gin.Context) (*database.Project, bool) {
	projectID := strings.TrimSpace(c.Param("id"))
	session, ok := security.CurrentSession(c)
	if !ok || !h.db.UserCanAccessResource(session.UserID, session.Scope, "project", projectID) {
		c.JSON(http.StatusForbidden, gin.H{"error": "access denied for this project"})
		return nil, false
	}
	project, err := h.db.GetProject(projectID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "project not found"})
		return nil, false
	}
	return project, true
}

// GetProjectScopeGate GET /api/projects/:id/scope-gate reports the persisted
// per-project target-scope gate. It is refused when interception is disabled.
func (h *ProjectHandler) GetProjectScopeGate(c *gin.Context) {
	if !h.scopeGateAvailable(c) {
		return
	}
	project, ok := h.scopeGateProject(c)
	if !ok {
		return
	}
	gate, err := h.db.GetProjectScopeGate(project.ID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gate)
}

type projectScopeGateRequest struct {
	Enabled *bool `json:"enabled" binding:"required"`
}

// UpdateProjectScopeGate PUT /api/projects/:id/scope-gate flips the per-project
// target-scope gate and records the flip in the platform audit log.
func (h *ProjectHandler) UpdateProjectScopeGate(c *gin.Context) {
	if !h.scopeGateAvailable(c) {
		return
	}
	project, ok := h.scopeGateProject(c)
	if !ok {
		return
	}
	var req projectScopeGateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	enabled := req.Enabled != nil && *req.Enabled
	gate, err := h.db.SetProjectScopeGate(project.ID, enabled, hitlSessionActor(c), time.Now())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if h.audit != nil {
		h.audit.RecordOK(c, "project", "scope_gate_toggle", "Project target-scope gate toggled", "project", project.ID, map[string]interface{}{
			"enabled": enabled,
		})
	}
	c.JSON(http.StatusOK, gate)
}
