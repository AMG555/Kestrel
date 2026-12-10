package llm

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

// anthropicPromptCacheLimit is Anthropic's documented maximum number of
// cache_control breakpoints in a single request. This client uses at most two
// (end of the system prompt and end of the tool list) and leaves the rest of
// the budget for callers that add their own breakpoints.
const anthropicPromptCacheLimit = 4

// newAnthropicPromptCacheClient wraps base so that Anthropic Messages API
// requests carry prompt-caching breakpoints on the stable part of the prompt.
//
// Kestrel's agent loops re-send the same system prompt and tool definitions on
// every turn. Anthropic only reuses a prefix that has an explicit
// cache_control breakpoint, so without one every turn pays full input price.
// This client marks the last system block and the last tool definition as
// ephemeral, so the system+tools prefix is written once and then billed at the
// cached rate for the rest of the run.
//
// It is a field-level addition only: requests still originate from Eino's
// native agenticclaude model and remain Anthropic Messages API requests. It is
// idempotent (a body that already declares any cache_control is left exactly as
// it is) and a no-op for anything it cannot parse.
func newAnthropicPromptCacheClient(base *http.Client) *http.Client {
	if base == nil {
		base = http.DefaultClient
	}
	cloned := *base
	transport := base.Transport
	if transport == nil {
		transport = http.DefaultTransport
	}
	cloned.Transport = &anthropicPromptCacheRoundTripper{base: transport}
	return &cloned
}

type anthropicPromptCacheRoundTripper struct {
	base http.RoundTripper
}

func (rt *anthropicPromptCacheRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.Body == nil || req.Method != http.MethodPost {
		return rt.base.RoundTrip(req)
	}
	body, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, fmt.Errorf("read Anthropic prompt-cache request: %w", err)
	}
	_ = req.Body.Close()

	// Idempotent: anything already carrying a breakpoint (ours on a retry, or a
	// caller's own) is forwarded untouched, so a request is never double-marked
	// and the cache prefix stays byte-stable across turns.
	if bytes.Contains(body, []byte(`"cache_control"`)) {
		return rt.forward(req, body)
	}

	var payload map[string]any
	if uerr := json.Unmarshal(body, &payload); uerr != nil || payload == nil {
		return rt.forward(req, body)
	}
	if _, ok := payload["model"]; !ok {
		return rt.forward(req, body)
	}
	if !markPromptCacheBreakpoints(payload) {
		return rt.forward(req, body)
	}
	rewritten, merr := json.Marshal(payload)
	if merr != nil {
		return rt.forward(req, body)
	}
	return rt.forward(req, rewritten)
}

// forward sends body through base, replacing the request body so a downstream
// retry (or a seek on GetBody) sees the same bytes.
func (rt *anthropicPromptCacheRoundTripper) forward(req *http.Request, body []byte) (*http.Response, error) {
	req.Body = io.NopCloser(bytes.NewReader(body))
	req.ContentLength = int64(len(body))
	req.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(body)), nil
	}
	return rt.base.RoundTrip(req)
}

// markPromptCacheBreakpoints adds ephemeral cache_control breakpoints to the
// system prompt and the last tool. It reports whether it changed the payload.
func markPromptCacheBreakpoints(payload map[string]any) bool {
	breakpoints := 0
	changed := false

	// The system prompt: Anthropic accepts either a string or an array of text
	// blocks. Convert the string form to blocks so a breakpoint can be attached
	// to the end of it.
	switch sys := payload["system"].(type) {
	case string:
		if sys != "" {
			payload["system"] = []any{map[string]any{
				"type":          "text",
				"text":          sys,
				"cache_control": ephemeralCacheControl(),
			}}
			breakpoints++
			changed = true
		}
	case []any:
		if len(sys) > 0 {
			if last, ok := sys[len(sys)-1].(map[string]any); ok {
				last["cache_control"] = ephemeralCacheControl()
				breakpoints++
				changed = true
			}
		}
	}

	// The tool definitions: cache breakpoints sit on the last tool of the list.
	if breakpoints < anthropicPromptCacheLimit {
		if tools, ok := payload["tools"].([]any); ok && len(tools) > 0 {
			if last, ok := tools[len(tools)-1].(map[string]any); ok {
				last["cache_control"] = ephemeralCacheControl()
				changed = true
			}
		}
	}
	return changed
}

func ephemeralCacheControl() map[string]any {
	return map[string]any{"type": "ephemeral"}
}
