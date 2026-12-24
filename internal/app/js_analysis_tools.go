package app

import (
	"context"
	"fmt"
	"strings"

	"kestrel/internal/config"
	"kestrel/internal/discovery"
	"kestrel/internal/jsanalyze"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"

	"go.uber.org/zap"
)

// registerJSAnalysisTools registers the opt-in passive JavaScript capture
// analyzer. Off by default: unless js_analysis.enabled is true no tool is
// registered and no script analysis is exposed. The tool is local only, never
// executes the supplied script and makes no network request. Secret candidate
// values are never returned. When discovery is also enabled, crawl_surface
// records bounded analysis summaries on fetched script nodes and page inline
// scripts without making any additional request.
func registerJSAnalysisTools(mcpServer *mcp.Server, cfg *config.Config, logger *zap.Logger) {
	if mcpServer == nil || cfg == nil || !cfg.JSAnalysis.Enabled {
		if logger != nil {
			logger.Debug("javascript analysis tool not registered (not enabled)")
		}
		return
	}

	mcpServer.RegisterTool(mcp.Tool{
		Name: builtin.ToolAnalyzeJavaScriptCapture,
		Description: "Passive, local-only static scan of a caller-supplied JavaScript capture (at most 1 MiB). " +
			"Executes nothing and sends NO network request: extracts candidate endpoint references (absolute http/https URL, websocket URL and quoted root-relative paths with static assets excluded), query parameter names, source-map references, redacted secret-candidate indicators and static DOM-XSS source-to-sink candidates. " +
			"URL query strings, fragments and userinfo are stripped from reported endpoints; query parameter names are returned separately. Source maps are never fetched. " +
			"Secret candidates report only pattern, confidence, line, column and byte length (plus a safe key name for generic assignments) — never the matched value. " +
			"DOM-XSS leads report canonical source and sink names, optional tainted variable name, confidence and line/column — never a source-code excerpt; taint tracking is a bounded simple-assignment text pass, not a JavaScript parser or browser. " +
			"Results are regex/text-scan leads, not proof that an endpoint exists or is in scope, that a candidate secret is valid or exposed, or that a vulnerability exists; verify findings through normal scoped testing and evidence binding. " +
			"When discovery.enabled is also true, crawl_surface attaches bounded summaries to fetched script nodes and inline scripts without extra requests.",
		ShortDescription: "Passive local JavaScript capture analysis for endpoint, secret and DOM-XSS leads",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"script": map[string]interface{}{
					"type":        "string",
					"description": "JavaScript text to scan (at most 1048576 bytes). It is treated as text only and never executed.",
				},
			},
			"required": []string{"script"},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		raw, ok := args["script"]
		if !ok || raw == nil {
			return textResult("error: script is required", true), nil
		}
		script, isString := raw.(string)
		if !isString {
			return textResult("error: script must be a string", true), nil
		}
		if strings.TrimSpace(script) == "" {
			return textResult("error: script is required", true), nil
		}
		if len(script) > jsanalyze.MaxScriptBytes {
			return textResult(fmt.Sprintf("error: script exceeds %d bytes; pass a prefix", jsanalyze.MaxScriptBytes), true), nil
		}

		result := jsanalyze.Analyze(jsanalyze.Input{Body: []byte(script)})
		payload := map[string]interface{}{
			"provenance":           "caller_supplied_script_capture",
			"machine_observed":     false,
			"network_request_made": false,
			"script_executed":      false,
			"script_scanned_bytes": result.ScriptScannedBytes,
			"script_truncated":     result.ScriptTruncated,
			"analysis_truncated":   result.Truncated,
			"counts": map[string]interface{}{
				"endpoints":         len(result.Endpoints),
				"query_parameters":  len(result.QueryParameters),
				"source_maps":       len(result.SourceMaps),
				"secret_candidates": len(result.SecretCandidates),
				"dom_xss_leads":     len(result.DOMXSSLeads),
			},
			"endpoints":         result.Endpoints,
			"query_parameters":  result.QueryParameters,
			"source_maps":       result.SourceMaps,
			"secret_candidates": result.SecretCandidates,
			"dom_xss_leads":     result.DOMXSSLeads,
			"notes": []string{
				"Static text/regex scan of the supplied capture only; the script was not parsed or executed and no network request was made. Endpoint references are candidates, not proof that a path exists or is in scope.",
				"Reported endpoints have query strings, fragments and userinfo removed; URL query parameter names are extracted separately and values are not returned.",
				"Secret candidates are redacted pattern matches: no matched value is returned. They are leads that may be false positives, public values or rotated credentials and do not by themselves establish exposure or a vulnerability; verify with scoped testing before recording a finding. Source maps are listed only and never fetched.",
				"DOM-XSS leads are static source-to-sink candidates from a bounded text pass with simple same-script variable tracking: no source-code excerpt is returned, dynamic construction/minification/obfuscation can hide flows, and a lead is not proof that attacker input reaches the sink or executes in a browser. Confirm with scoped browser or response evidence before recording a finding.",
			},
		}
		return compactJSONResult(payload, false), nil
	})
}

// summarizeDiscoveryJavaScript aggregates the bounded per-node analysis
// summaries persisted on crawl nodes. Counts are summed per analyzed block;
// list fields are deduplicated and bounded by jsanalyze.
func summarizeDiscoveryJavaScript(nodes []*discovery.Node) jsanalyze.Summary {
	var summaries []jsanalyze.Summary
	for _, node := range nodes {
		if node == nil || node.Attributes == nil {
			continue
		}
		for _, key := range []string{"javascript_analysis", "inline_javascript_analysis"} {
			switch v := node.Attributes[key].(type) {
			case jsanalyze.Summary:
				summaries = append(summaries, v)
			case *jsanalyze.Summary:
				if v != nil {
					summaries = append(summaries, *v)
				}
			}
		}
	}
	return jsanalyze.MergeSummaries(summaries...)
}
