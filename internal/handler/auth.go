package handler

import (
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"kestrel/internal/audit"
	"kestrel/internal/config"
	"kestrel/internal/security"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

// AuthHandler handles authentication-related endpoints.
type AuthHandler struct {
	manager     *security.AuthManager
	config      *config.Config
	configPath  string
	logger      *zap.Logger
	audit       *audit.Service
	userLimiter *security.RateLimiter
}

// SetAudit wires platform audit logging.
func (h *AuthHandler) SetAudit(s *audit.Service) {
	h.audit = s
}

// NewAuthHandler creates a new AuthHandler.
func NewAuthHandler(manager *security.AuthManager, cfg *config.Config, configPath string, logger *zap.Logger) *AuthHandler {
	return &AuthHandler{
		manager:     manager,
		config:      cfg,
		configPath:  configPath,
		logger:      logger,
		userLimiter: security.NewRateLimiter(5, 1*time.Minute),
	}
}

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password" binding:"required"`
}

type changePasswordRequest struct {
	OldPassword     string `json:"oldPassword"`
	NewPassword     string `json:"newPassword"`
	CurrentPassword string `json:"current_password"`
	NewPasswordAlt  string `json:"new_password"`
}

// Login verifies password and returns a session token.
func (h *AuthHandler) Login(c *gin.Context) {
	var req loginRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "password cannot be empty"})
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" || utf8.RuneCountInString(req.Username) > 64 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "username cannot be empty and must not exceed 64 characters"})
		return
	}

	userKey := strings.ToLower(req.Username)
	if h.userLimiter != nil && !h.userLimiter.Allow(userKey) {
		if h.audit != nil {
			h.audit.Record(c, audit.Entry{
				Level:    "warn",
				Category: "auth",
				Action:   "login",
				Result:   "failure",
				Message:  "login rate limit exceeded for username",
				Actor:    req.Username,
			})
		}
		c.JSON(http.StatusTooManyRequests, gin.H{"error": "too many login attempts for this account, please try again later"})
		return
	}

	token, expiresAt, err := h.manager.Authenticate(req.Username, req.Password)
	if err != nil {
		if errors.Is(err, security.ErrInvalidPassword) {
			if h.audit != nil {
				h.audit.Record(c, audit.Entry{
					Level:    "warn",
					Category: "auth",
					Action:   "login",
					Result:   "failure",
					Message:  "login failed: incorrect password",
					Actor:    strings.TrimSpace(req.Username),
				})
			}
			c.JSON(http.StatusUnauthorized, gin.H{"error": "incorrect password"})
			return
		}
		// Internal failures (database errors, missing auth store, signing
		// errors) are not credential failures: report them as server errors
		// instead of masking them behind a 401 that misleads operators.
		if h.logger != nil {
			h.logger.Error("login failed", zap.Error(err))
		}
		if h.audit != nil {
			h.audit.Record(c, audit.Entry{
				Level:    "error",
				Category: "auth",
				Action:   "login",
				Result:   "failure",
				Message:  "login failed: authentication service error",
				Actor:    strings.TrimSpace(req.Username),
			})
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "login failed"})
		return
	}
	session, ok := h.manager.ValidateToken(token)
	if !ok {
		if h.logger != nil {
			h.logger.Error("login issued a token that failed validation")
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "login failed"})
		return
	}

	if h.audit != nil {
		h.audit.Record(c, audit.Entry{
			Category:    "auth",
			Action:      "login",
			Result:      "success",
			SessionHint: audit.HintFromToken(token),
			Message:     "login successful",
			Actor:       session.Username,
			Detail: map[string]interface{}{
				"expires_at": expiresAt.UTC().Format(time.RFC3339),
			},
		})
	}

	c.JSON(http.StatusOK, gin.H{
		"token":                token,
		"expires_at":           expiresAt.UTC().Format(time.RFC3339),
		"session_duration_hr":  h.manager.SessionDurationHours(),
		"id":                   session.UserID,
		"user_id":              session.UserID,
		"username":             session.Username,
		"display_name":         session.DisplayName,
		"must_change_password": session.MustChangePassword,
		"user": gin.H{
			"id":                   session.UserID,
			"username":             session.Username,
			"display_name":         session.DisplayName,
			"must_change_password": session.MustChangePassword,
		},
		"roles":             session.Roles,
		"permissions":       permissionKeys(session.Permissions),
		"permission_scopes": session.PermissionScopes,
		"scope":             session.Scope,
	})
}

// Logout revokes the current session token.
func (h *AuthHandler) Logout(c *gin.Context) {
	token := c.GetString(security.ContextAuthTokenKey)
	if token == "" {
		authHeader := c.GetHeader("Authorization")
		if len(authHeader) > 7 && strings.EqualFold(authHeader[:7], "Bearer ") {
			token = strings.TrimSpace(authHeader[7:])
		} else {
			token = strings.TrimSpace(authHeader)
		}
	}

	h.manager.RevokeToken(token)
	if h.audit != nil {
		h.audit.Record(c, audit.Entry{
			Category: "auth",
			Action:   "logout",
			Result:   "success",
			Message:  "logged out",
		})
	}
	c.JSON(http.StatusOK, gin.H{"message": "Logged out successfully"})
}

// ChangePassword updates the login password.
func (h *AuthHandler) ChangePassword(c *gin.Context) {
	var req changePasswordRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid parameter"})
		return
	}

	oldPassword := req.OldPassword
	if oldPassword == "" {
		oldPassword = req.CurrentPassword
	}
	newPassword := req.NewPassword
	if newPassword == "" {
		newPassword = req.NewPasswordAlt
	}

	if oldPassword == "" || newPassword == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "current password and new password cannot be empty"})
		return
	}

	if len(newPassword) < 8 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "new password must be at least 8 characters"})
		return
	}

	if oldPassword == newPassword {
		c.JSON(http.StatusBadRequest, gin.H{"error": "new password cannot be the same as the old password"})
		return
	}

	session, _ := security.CurrentSession(c)
	if session.Username == "" {
		session.Username = "admin"
	}
	if !h.manager.CheckUserPassword(session.Username, oldPassword) {
		if h.audit != nil {
			h.audit.Record(c, audit.Entry{
				Level:    "warn",
				Category: "auth",
				Action:   "change_password",
				Result:   "failure",
				Message:  "change password failed: current password is incorrect",
			})
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": "current password is incorrect"})
		return
	}

	if session.UserID == "" {
		session.UserID = "admin"
	}
	if err := h.manager.UpdateUserPassword(session.UserID, newPassword); err != nil {
		if h.logger != nil {
			h.logger.Error("update user password failed", zap.Error(err))
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "update user password failed"})
		return
	}

	if h.logger != nil {
		h.logger.Info("login password updated, all sessions invalidated")
	}

	if h.audit != nil {
		h.audit.Record(c, audit.Entry{
			Category: "auth",
			Action:   "change_password",
			Result:   "success",
			Message:  "login password changed",
		})
	}

	c.JSON(http.StatusOK, gin.H{"message": "Password updated, please log in again with the new password"})
}

// Validate returns the current session status.
func (h *AuthHandler) Validate(c *gin.Context) {
	token := c.GetString(security.ContextAuthTokenKey)
	if token == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "session is invalid"})
		return
	}

	session, ok := h.manager.ValidateToken(token)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "session expired"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"token":      session.Token,
		"expires_at": session.ExpiresAt.UTC().Format(time.RFC3339),
		"user": gin.H{
			"id":                   session.UserID,
			"username":             session.Username,
			"display_name":         session.DisplayName,
			"must_change_password": session.MustChangePassword,
		},
		"id":                   session.UserID,
		"user_id":              session.UserID,
		"username":             session.Username,
		"display_name":         session.DisplayName,
		"must_change_password": session.MustChangePassword,
		"roles":                session.Roles,
		"permissions":          permissionKeys(session.Permissions),
		"permission_scopes":    session.PermissionScopes,
		"scope":                session.Scope,
	})
}

func permissionKeys(perms map[string]bool) []string {
	keys := make([]string, 0, len(perms))
	for key, ok := range perms {
		if ok {
			keys = append(keys, key)
		}
	}
	return keys
}
