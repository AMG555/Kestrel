// Package llm provides the multi-provider model clients: OpenAI-compatible
// chat endpoints (including self-hosted servers exposing an OpenAI-compatible
// API) and Anthropic/Claude through Eino's native Messages API component.
// Provider selection and channel configuration are driven by the application
// config. There is no offline rule-based fallback; an AI channel must be
// configured for agent runs.
package llm
