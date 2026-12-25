package app

import (
	"context"
	"fmt"
	"strings"

	"kestrel/internal/config"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"
	"kestrel/internal/reflectionanalyze"

	"go.uber.org/zap"
)

// registerReflectionAnalysisTools registers the opt-in passive reflection
// context analyzer. Off by default: unless reflection_analysis.enabled is true
// no tool is registered. The tool is local only: it never sends a network
// request, executes nothing, never creates a finding and never counts in
// coverage.
func registerReflectionAnalysisTools(mcpServer *mcp.Server, cfg *config.Config, logger *zap.Logger) {
	if mcpServer == nil || cfg == nil || !cfg.ReflectionAnalysis.Enabled {
		if logger != nil {
			logger.Debug("reflection analysis tool not registered (not enabled)")
		}
		return
	}

	mcpServer.RegisterTool(mcp.Tool{
		Name: builtin.ToolAnalyzeReflectionCapture,
		Description: "Passive, local-only classification of a caller-supplied probe reflection in a supplied response capture (at most 1 MiB; optional baseline up to 1 MiB and optional content_type hint). " +
			"Sends NO network request and executes neither HTML nor JavaScript. " +
			"Locates exact raw occurrences of the probe and common HTML-entity, URL, JavaScript-escape and JSON-escape encodings (or an alphanumeric token when only a partial transformation is present), then reports bounded line/column/offset/snippet entries with an approximate context (HTML text, tag/attribute area, quoted/unquoted attribute value, comment, declaration/CDATA, script block/string/template/comment, style block, raw-text element, or non-HTML document). " +
			"The tokenizer is approximate, not a browser or JavaScript parser; context is the state at the start of the matched probe and does not prove browser execution. Optional baseline comparison marks occurrences whose form and context also appear in the baseline so static content is not mistaken for input-derived reflection. " +
			"Returns deterministic leads for context breakout syntax, event-handler/srcdoc/URL-scheme (javascript/data-html/data-svg/vbscript) contexts, encoded-only or partial reflections, baseline overlap and non-HTML content, plus a bounded benign next-probe plan (probe_suggestions) per observed context: harmless custom-element, data-attribute, quote-closure or marker probes only, with no script, event handler, URL scheme or network callback included and nothing executed. " +
			"Leads and probe suggestions are review hints, not proof of vulnerability, never findings and never coverage. Any follow-up probe must be sent only within existing scope; verify suspected XSS with benign execution evidence before recording it.",
		ShortDescription: "Local reflection context and encoding classification from a response capture",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"probe": map[string]interface{}{
					"type":        "string",
					"description": "Exact caller-supplied probe or marker text to locate in the response (at most 4096 bytes). It is matched as text and never executed.",
				},
				"response": map[string]interface{}{
					"type":        "string",
					"description": "Response body text capture containing the possible reflection (at most 1048576 bytes). Analyzed locally only.",
				},
				"baseline": map[string]interface{}{
					"type":        "string",
					"description": "Optional baseline response body captured without the probe (at most 1048576 bytes). Used to mark reflections with the same form and context that already occur in the baseline.",
				},
				"content_type": map[string]interface{}{
					"type":        "string",
					"description": "Optional response Content-Type header value (at most 256 bytes). Parameters are ignored; non-HTML/XML types skip markup-context parsing.",
				},
			},
			"required": []string{"probe", "response"},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		rawProbe, ok := args["probe"]
		if !ok || rawProbe == nil {
			return textResult("error: probe is required", true), nil
		}
		probe, isString := rawProbe.(string)
		if !isString {
			return textResult("error: probe must be a string", true), nil
		}
		if strings.TrimSpace(probe) == "" {
			return textResult("error: probe is required", true), nil
		}
		if len(probe) > reflectionanalyze.MaxProbeBytes {
			return textResult(fmt.Sprintf("error: probe exceeds %d bytes; pass a shorter marker or payload", reflectionanalyze.MaxProbeBytes), true), nil
		}

		rawResponse, ok := args["response"]
		if !ok || rawResponse == nil {
			return textResult("error: response is required", true), nil
		}
		response, isString := rawResponse.(string)
		if !isString {
			return textResult("error: response must be a string", true), nil
		}
		if response == "" {
			return textResult("error: response is required", true), nil
		}
		if len(response) > reflectionanalyze.MaxBodyBytes {
			return textResult(fmt.Sprintf("error: response exceeds %d bytes; pass a prefix", reflectionanalyze.MaxBodyBytes), true), nil
		}

		var baseline string
		baselineProvided := false
		if rawBaseline, exists := args["baseline"]; exists && rawBaseline != nil {
			s, isString := rawBaseline.(string)
			if !isString {
				return textResult("error: baseline must be a string", true), nil
			}
			if len(s) > reflectionanalyze.MaxBodyBytes {
				return textResult(fmt.Sprintf("error: baseline exceeds %d bytes; pass a prefix", reflectionanalyze.MaxBodyBytes), true), nil
			}
			baseline = s
			baselineProvided = true
		}

		var contentType string
		if rawContentType, exists := args["content_type"]; exists && rawContentType != nil {
			s, isString := rawContentType.(string)
			if !isString {
				return textResult("error: content_type must be a string", true), nil
			}
			if len(s) > reflectionanalyze.MaxContentTypeBytes {
				return textResult(fmt.Sprintf("error: content_type exceeds %d bytes", reflectionanalyze.MaxContentTypeBytes), true), nil
			}
			contentType = s
		}

		result := reflectionanalyze.Analyze(reflectionanalyze.Input{
			Probe:            probe,
			Response:         []byte(response),
			Baseline:         []byte(baseline),
			BaselineProvided: baselineProvided,
			ContentType:      contentType,
		})
		payload := map[string]interface{}{
			"provenance":                "caller_supplied_reflection_capture",
			"machine_observed":          false,
			"network_request_made":      false,
			"response_executed":         false,
			"probe_bytes":               result.ProbeBytes,
			"probe_truncated":           result.ProbeTruncated,
			"response_scanned_bytes":    result.ResponseScannedBytes,
			"response_truncated":        result.ResponseTruncated,
			"baseline_provided":         result.BaselineProvided,
			"baseline_scanned_bytes":    result.BaselineScannedBytes,
			"baseline_truncated":        result.BaselineTruncated,
			"content_type":              result.ContentType,
			"content_type_class":        result.ContentTypeClass,
			"content_type_assumed_html": result.ContentTypeAssumedHTML,
			"reflection_state":          result.ReflectionState,
			"baseline_comparison":       result.BaselineComparison,
			"analysis_truncated":        result.Truncated,
			"counts": map[string]interface{}{
				"reflections":       len(result.Reflections),
				"leads":             len(result.Leads),
				"probe_suggestions": len(result.ProbeSuggestions),
				"by_form":           result.FormCounts,
				"by_context":        result.ContextCounts,
			},
			"reflections":       result.Reflections,
			"probe_suggestions": result.ProbeSuggestions,
			"leads":             result.Leads,
			"notes": []string{
				"Local text/markup analysis of the supplied captures only: no network request was made and neither HTML nor JavaScript was executed. This is not a browser parser or a full JavaScript parser; context is the approximate state at the start of each matched probe and can differ from browser error recovery or dynamic DOM behavior.",
				"Reflections and leads are triage hints, not proof of a vulnerability or coverage. Raw reflection syntax in a risky context still needs scoped browser/execution evidence; encoded or baseline-present reflections may still matter at a client-side decoding sink, and a missing breakout lead does not prove safety.",
				"Encoded-form matching covers common HTML-entity, URL, JavaScript-escape and JSON-escape variants plus a bounded partial alphanumeric-token fallback; other transformations may be missed. Output is bounded to 25 reflections with line/column/offset and a sanitized snippet from the supplied capture; snippet text is untrusted capture data.",
				"Supplying a baseline marks occurrences whose form and context count appears in the baseline; text-count comparison is a heuristic and can be confounded by dynamic content, repeated markers or tokenized pages. Check truncation flags before relying on a comparison.",
				"Probe suggestions are local planning hints derived from the approximate context of the supplied reflection: each contains only a deterministic marker with a harmless custom element, data attribute, benign assignment or quote closure. No suggestion contains a script tag, event handler, URL scheme or network callback, nothing is sent or executed by this tool, and a suggestion is not proof of XSS. Send follow-up probes only inside existing scope and verify with scoped execution evidence before recording a finding.",
			},
		}
		return compactJSONResult(payload, false), nil
	})
}
