package app

import (
	"context"
	"fmt"
	"strings"

	"kestrel/internal/config"
	"kestrel/internal/discovery"
	"kestrel/internal/headeranalysis"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"

	"go.uber.org/zap"
)

// registerHeaderAnalysisTools registers the opt-in passive HTTP hardening
// header analyzer. Off by default: unless header_analysis.enabled is true no
// tool is registered. The tool reads only caller-supplied headers, sends no
// network request, never returns cookie values and never creates a finding or
// coverage entry.
func registerHeaderAnalysisTools(mcpServer *mcp.Server, cfg *config.Config, logger *zap.Logger) {
	if mcpServer == nil || cfg == nil || !cfg.HeaderAnalysis.Enabled {
		if logger != nil {
			logger.Debug("header analysis tool not registered (not enabled)")
		}
		return
	}

	mcpServer.RegisterTool(mcp.Tool{
		Name: builtin.ToolAnalyzeHTTPHeaders,
		Description: "Passive, local-only analysis of a caller-supplied HTTP response header capture for hardening posture leads. " +
			"Sends NO network request, executes nothing and never creates a finding or coverage record. " +
			"Provide response headers as a name -> string or array-of-strings object (at most 200 names / 256 values; 8 KiB per value) and optionally the request URL (only its scheme is used for HTTPS-only checks). " +
			"Checks Content-Security-Policy (missing on HTML, empty, missing effective script policy, unsafe-inline, unsafe-eval, wildcard script source), Strict-Transport-Security (missing on https, invalid/zero/short max-age, ignored over http), X-Content-Type-Options, clickjacking protection (X-Frame-Options or CSP frame-ancestors on HTML), Referrer-Policy, Set-Cookie attributes (Secure, HttpOnly, SameSite and __Host-/__Secure- prefix requirements) and CORS allow-origin contradictions. " +
			"Cookie values are never parsed into results: only cookie names, prefix and attribute flags are returned. Lead details are fixed phrases and never echo raw header or cookie content. " +
			"Leads are deterministic triage hints, not proof of a vulnerability; a missing header may be intentional for an API/static response and headers can be added or altered by intermediaries. Verify any suspected issue in scope before recording a finding.",
		ShortDescription: "Passive local HTTP hardening header analysis from a response capture",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"url": map[string]interface{}{
					"type":        "string",
					"description": "Optional request URL (at most 2048 bytes); only its scheme is inspected. Query strings, fragments and credentials are ignored and never returned.",
				},
				"headers": map[string]interface{}{
					"type":        "object",
					"description": "Response headers mapping header name to a string or array of strings. Header names are case-insensitive; Set-Cookie values are never returned.",
					"additionalProperties": map[string]interface{}{
						"oneOf": []interface{}{
							map[string]interface{}{"type": "string"},
							map[string]interface{}{
								"type":  "array",
								"items": map[string]interface{}{"type": "string"},
							},
						},
					},
				},
			},
			"required": []string{"headers"},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		var urlValue string
		if raw, ok := args["url"]; ok && raw != nil {
			s, isString := raw.(string)
			if !isString {
				return textResult("error: url must be a string", true), nil
			}
			urlValue = strings.TrimSpace(s)
		}
		if len(urlValue) > headeranalysis.MaxURLBytes {
			return textResult(fmt.Sprintf("error: url exceeds %d bytes", headeranalysis.MaxURLBytes), true), nil
		}
		rawHeaders, ok := args["headers"]
		if !ok || rawHeaders == nil {
			return textResult("error: headers is required", true), nil
		}
		headers, err := techFingerprintHeadersArg(rawHeaders)
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		if len(headers) == 0 {
			return textResult("error: headers must contain at least one header", true), nil
		}

		result := headeranalysis.Analyze(headeranalysis.Input{URL: urlValue, Headers: headers})
		byCategory := map[string]int{}
		byRule := map[string]int{}
		for _, lead := range result.Leads {
			byCategory[lead.Category]++
			byRule[lead.Rule]++
		}
		payload := map[string]interface{}{
			"provenance":           "caller_supplied_header_capture",
			"machine_observed":     false,
			"network_request_made": false,
			"response_executed":    false,
			"url_scheme":           result.URLScheme,
			"content_type_class":   result.ContentTypeClass,
			"analysis_truncated":   result.Truncated,
			"skipped_headers":      result.SkippedHeaders,
			"skipped_cookies":      result.SkippedCookies,
			"counts": map[string]interface{}{
				"leads":       len(result.Leads),
				"cookies":     len(result.Cookies),
				"by_category": byCategory,
				"by_rule":     byRule,
			},
			"cookies": result.Cookies,
			"leads":   result.Leads,
			"notes": []string{
				"Local analysis of the supplied headers only: no network request was made and nothing was executed. Leads are triage hints about configuration posture, not proof that a vulnerability exists or is exploitable; missing headers can be intentional for APIs/static responses and intermediaries may add or alter headers.",
				"Cookie values are never returned or included in leads; only cookie names, prefix and parsed attribute flags are reported. Duplicate or conflicting Set-Cookie values are summarized per header line.",
				"HTML-only checks require a Content-Type of text/html or application/xhtml+xml; HSTS absence is only flagged for an https URL (an http URL is checked for an ignored HSTS header instead). CSP parsing is a bounded directive scanner, not a full browser policy engine; multiple CSP header fields are intersected conservatively. Verify suspected issues in scope and with actual response evidence before recording a finding.",
			},
		}
		return compactJSONResult(payload, false), nil
	})
}

// summarizeDiscoveryHeaderAnalysis aggregates the compact per-node header
// analysis summaries persisted on crawl nodes.
func summarizeDiscoveryHeaderAnalysis(nodes []*discovery.Node) headeranalysis.Summary {
	var summaries []headeranalysis.Summary
	for _, node := range nodes {
		if node == nil || node.Attributes == nil {
			continue
		}
		switch v := node.Attributes["header_analysis"].(type) {
		case headeranalysis.Summary:
			summaries = append(summaries, v)
		case *headeranalysis.Summary:
			if v != nil {
				summaries = append(summaries, *v)
			}
		}
	}
	return headeranalysis.MergeSummaries(summaries...)
}
