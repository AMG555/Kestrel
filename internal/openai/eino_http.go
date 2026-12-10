package openai

import (
	"net/http"

	"kestrel/internal/config"
	"kestrel/internal/llmrec"
)

// NewEinoHTTPClient adds OpenAI-compatible request fixes, SSE error decoding,
// and successful-stream heartbeat sanitation.
// Claude channels use Eino's native agenticclaude model and never enter here.
func NewEinoHTTPClient(cfg *config.OpenAIConfig, base *http.Client) *http.Client {
	if base == nil {
		base = http.DefaultClient
	}
	cloned := *base
	transport := base.Transport
	if transport == nil {
		transport = http.DefaultTransport
	}
	transport = &reasoningToolChoiceCompatRoundTripper{base: transport, cfg: cfg}
	transport = &einoSSEErrorRoundTripper{base: transport}
	transport = &einoSSESanitizingRoundTripper{base: transport}
	cloned.Transport = transport
	// Optional deterministic record/replay for tests and offline repro: inert
	// unless KESTREL_LLM_RECORD / KESTREL_LLM_REPLAY is set.
	return llmrec.WrapHTTPClient(&cloned)
}
