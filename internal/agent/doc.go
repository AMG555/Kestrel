// Package agent implements the single-agent ReAct loop driven by a configured
// LLM channel. It manages conversation history, tool dispatch via MCP, HITL
// blocking, session tracking, and streaming output to callers. There is no
// offline rule-based fallback loop.
package agent
