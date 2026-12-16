package app

import (
	"time"

	"kestrel/internal/config"

	"github.com/gin-gonic/gin"
)

// healthResponse builds the unauthenticated health document. It is a separate
// function so the demo posture is testable: the public demo must not name the
// model that powers it, and a health endpoint is the easiest place to leak one
// without noticing.
func healthResponse(cfg *config.Config, toolNames []string, demo bool) gin.H {
	version := cfg.Version
	if version == "" {
		version = "v1.0.0"
	}
	body := gin.H{
		"status":      "ok",
		"version":     version,
		"agent_modes": []string{"single", "multi_agent"},
		"hitl_modes":  []string{"auto", "interactive", "strict"},
		"tools":       toolNames,
		"time":        time.Now().UTC().Format(time.RFC3339),
	}
	if demo {
		// The demo is a hosted model the visitor may try; which one is not their
		// business, and naming it invites both fingerprinting and prompt games.
		body["demo"] = true
		body["llm_provider"] = "hosted demo model"
		return body
	}
	provider := cfg.OpenAI.Model
	if provider == "" {
		provider = "stub (rule-based)"
	}
	body["llm_provider"] = provider
	return body
}
