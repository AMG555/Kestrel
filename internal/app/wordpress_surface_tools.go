package app

import (
	"context"
	"fmt"
	"strings"

	"kestrel/internal/config"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"
	"kestrel/internal/wpsurface"

	"go.uber.org/zap"
)

// registerWordPressSurfaceTools registers the opt-in passive WordPress
// surface inventory tool. Off by default: unless wordpress_surface.enabled is
// true no tool is registered. The tool is local only: it sends no network
// request, fetches nothing and never creates a finding or coverage entry.
func registerWordPressSurfaceTools(mcpServer *mcp.Server, cfg *config.Config, logger *zap.Logger) {
	if mcpServer == nil || cfg == nil || !cfg.WordPressSurface.Enabled {
		if logger != nil {
			logger.Debug("WordPress surface tool not registered (not enabled)")
		}
		return
	}

	mcpServer.RegisterTool(mcp.Tool{
		Name: builtin.ToolAnalyzeWordPressCapture,
		Description: "Passive, local-only inventory of WordPress component references in caller-supplied captures. " +
			"Sends NO network request, fetches no extra paths, queries no bundled or external vulnerability database and creates no finding or coverage record. " +
			"Accepts any combination of a page capture (html, at most 1 MiB), REST route-index response JSON (rest_responses, at most 8 captures / 512 KiB each), plugin readme text (readmes, at most 16 captures / 256 KiB each, with a slug), theme stylesheet text (stylesheets, at most 16 captures / 128 KiB each, with a slug) and an optional URL whose path only is inspected (query, fragment and credentials are ignored). " +
			"Returns bounded WordPress signals, version candidates with source/confidence, plugin and theme slugs with status and bounded evidence, and normalized REST namespaces. " +
			"REST namespaces are shared candidates: a namespace can be registered by several plugins and never confirms an installation, and the analyzer does not map namespaces or versions to a guessed component or vulnerability. " +
			"An optional caller-supplied offline advisory catalog (advisories, at most 256 rules) can correlate observed component/core versions with caller-declared numeric version ranges or exact affected versions; matches are low-confidence triage hints with no severity calculation, CVSS score or exploit logic and never proof that a component, version or vulnerability is present. " +
			"Readme/stylesheet captures are caller-supplied file associations; page path references can be stale, bundled or spoofed. All results are passive triage hints, not proof that a component or version is active and never proof of a vulnerability.",
		ShortDescription: "Passive local WordPress plugin/theme/version reference inventory from captures",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"url": map[string]interface{}{
					"type":        "string",
					"description": "Optional request URL or path (at most 2048 bytes); only its path is inspected for /wp-content/ plugin/theme references. Query strings, fragments and credentials are ignored and never returned.",
				},
				"html": map[string]interface{}{
					"type":        "string",
					"description": "Optional page HTML capture (at most 1048576 bytes). Only plugin/theme path slugs, generator meta and WordPress markers are extracted; raw content is not echoed.",
				},
				"rest_responses": map[string]interface{}{
					"type":        "array",
					"description": "Optional REST route-index JSON responses (at most 8 captures, 524288 bytes each). Only namespaces and route prefixes are extracted; response bodies are not echoed. Non-JSON captures are counted as unparsed.",
					"items": map[string]interface{}{
						"type": "string",
					},
				},
				"readmes": map[string]interface{}{
					"type":        "array",
					"description": "Optional plugin readme.txt captures (at most 16 entries, 262144 bytes each). Each object has a slug and content; only the display name, stable tag and version metadata are extracted.",
					"items": map[string]interface{}{
						"type": "object",
						"properties": map[string]interface{}{
							"slug":    map[string]interface{}{"type": "string", "description": "Plugin slug: 1-64 lowercase letters, digits, dots, underscores or hyphens; no '..'."},
							"content": map[string]interface{}{"type": "string", "description": "Readme text captured from the plugin readme.txt (at most 262144 bytes)."},
						},
						"required": []string{"slug", "content"},
					},
				},
				"stylesheets": map[string]interface{}{
					"type":        "array",
					"description": "Optional theme style.css captures (at most 16 entries, 131072 bytes each). Each object has a slug and content; only Theme Name, Version and Template metadata are extracted.",
					"items": map[string]interface{}{
						"type": "object",
						"properties": map[string]interface{}{
							"slug":    map[string]interface{}{"type": "string", "description": "Theme slug: 1-64 lowercase letters, digits, dots, underscores or hyphens; no '..'."},
							"content": map[string]interface{}{"type": "string", "description": "Stylesheet text captured from the theme style.css (at most 131072 bytes)."},
						},
						"required": []string{"slug", "content"},
					},
				},
			},
			"advisories": map[string]interface{}{
				"type":        "array",
				"description": "Optional caller-supplied offline advisory catalog (at most 256 rules) for version correlation only. No bundled/external database is queried and no network request is made. Each object declares an id, component, kind (core/plugin/theme), optional introduced (inclusive lower bound), fixed (exclusive upper bound), exact affected_versions, optional severity (info/low/medium/high/critical), CWE and up to 8 absolute http(s) references; at least fixed or affected_versions is required and versions must be dotted numeric. References are returned as scheme, host and path only (userinfo/query/fragment stripped). Matches are low-confidence hints, not vulnerability findings.",
				"items": map[string]interface{}{
					"type": "object",
					"properties": map[string]interface{}{
						"id":                map[string]interface{}{"type": "string", "description": "Advisory identifier: 1-64 letters, digits, dots, underscores, colons or hyphens."},
						"component":         map[string]interface{}{"type": "string", "description": "Plugin/theme slug, or 'core'/'wordpress' for a core WordPress rule."},
						"kind":              map[string]interface{}{"type": "string", "description": "Closed kind: core, plugin or theme."},
						"introduced":        map[string]interface{}{"type": "string", "description": "Optional inclusive lower bound as dotted numeric version, e.g. 1.2.0."},
						"fixed":             map[string]interface{}{"type": "string", "description": "Optional exclusive upper bound as dotted numeric version, e.g. 1.5.2."},
						"affected_versions": map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}, "description": "Optional exact affected versions (at most 32 dotted numeric versions)."},
						"severity":          map[string]interface{}{"type": "string", "description": "Optional catalog-declared severity: info, low, medium, high or critical. Echoed from the caller catalog, never calculated."},
						"cwe":               map[string]interface{}{"type": "string", "description": "Optional CWE identifier such as CWE-79."},
						"references":        map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}, "description": "Optional reference URLs (at most 8 absolute http(s) URLs, never fetched; userinfo, query and fragment are stripped from output)."},
					},
					"required": []string{"id", "component", "kind"},
				},
			},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		input, err := wordPressSurfaceInputFromArgs(args)
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		result := wpsurface.Analyze(input)
		payload := map[string]interface{}{
			"provenance":                 "caller_supplied_wordpress_surface_capture",
			"machine_observed":           false,
			"network_request_made":       false,
			"content_executed":           false,
			"vulnerability_db_used":      false,
			"advisory_catalog_used":      len(input.Advisories) > 0,
			"advisory_catalog_entries":   len(input.Advisories),
			"wordpress_observed":         result.WordPressObserved,
			"analysis_truncated":         result.Truncated,
			"advisory_matches_truncated": result.AdvisoryMatchesTruncated,
			"signals":                    result.Signals,
			"version_candidates":         result.VersionCandidates,
			"plugins":                    result.Plugins,
			"themes":                     result.Themes,
			"rest_namespaces":            result.RESTNamespaces,
			"advisory_matches":           result.AdvisoryMatches,
			"counts": map[string]interface{}{
				"plugins":                 len(result.Plugins),
				"themes":                  len(result.Themes),
				"version_candidates":      len(result.VersionCandidates),
				"rest_namespaces":         len(result.RESTNamespaces),
				"signals":                 len(result.Signals),
				"advisory_matches":        len(result.AdvisoryMatches),
				"advisory_checks":         result.AdvisoryChecks,
				"advisory_not_evaluated":  result.AdvisoryNotEvaluated,
				"skipped_advisories":      result.SkippedAdvisories,
				"skipped_captures":        result.SkippedCaptures,
				"unparsed_rest_responses": result.UnparsedRESTResponses,
			},
			"captures": map[string]interface{}{
				"html_scanned_bytes":     result.HTMLScannedBytes,
				"html_truncated":         result.HTMLTruncated,
				"rest_responses_scanned": result.RESTResponsesScanned,
				"readmes_scanned":        result.ReadmesScanned,
				"stylesheets_scanned":    result.StylesheetsScanned,
			},
			"notes": []string{
				"Local analysis of the supplied captures only: no network request, no extra path fetch and no bundled or external vulnerability database was queried. Results are passive, spoofable and potentially stale hints, not proof that a plugin, theme or version is active and never a vulnerability finding.",
				"Advisory matches are computed only against the caller-supplied advisory catalog using dotted numeric version comparisons (<fixed with optional >=introduced, or exact affected_versions). Catalog severity/CWE and references (scheme, host and path only; userinfo/query/fragment stripped) are echoed as supplied and are not independently verified; no CVSS calculation, exploit logic or network lookup is performed. A potentially_affected result is a low-confidence triage hint, not proof of vulnerability; a not_evaluated result means the component was observed without a usable numeric version. Components absent from the captures produce no result.",
				"REST namespaces are shared candidates: multiple plugins can register the same namespace and core namespaces are filtered, but the remaining candidates are deliberately marked ambiguous and low confidence. No namespace or slug is mapped to a guessed product name here.",
				"Page references can appear in stale markup, bundled assets or comments. Plugin readme and theme stylesheet captures are only associated with the caller-supplied slug; the slug and file contents are not independently verified as belonging together.",
				"Raw capture bodies, URLs' query/fragment/credentials and arbitrary file content are not returned. Slugs and extracted display names are untrusted target data; output is bounded to 100 components per kind, 20 version candidates, 50 REST namespaces and 100 advisory results (256 catalog rules, 32 affected versions and 8 http(s) references per rule), with truncation and skipped/unparsed counts reported.",
			},
		}
		return compactJSONResult(payload, false), nil
	})
}

func wordPressSurfaceInputFromArgs(args map[string]interface{}) (wpsurface.Input, error) {
	var input wpsurface.Input
	provided := false

	if raw, ok := args["url"]; ok && raw != nil {
		s, isString := raw.(string)
		if !isString {
			return input, fmt.Errorf("url must be a string")
		}
		s = strings.TrimSpace(s)
		if len(s) > wpsurface.MaxURLBytes {
			return input, fmt.Errorf("url exceeds %d bytes", wpsurface.MaxURLBytes)
		}
		input.URL = s
		provided = provided || s != ""
	}

	if raw, ok := args["html"]; ok && raw != nil {
		s, isString := raw.(string)
		if !isString {
			return input, fmt.Errorf("html must be a string")
		}
		if len(s) > wpsurface.MaxHTMLBytes {
			return input, fmt.Errorf("html exceeds %d bytes; pass a bounded page capture", wpsurface.MaxHTMLBytes)
		}
		input.HTML = []byte(s)
		provided = provided || s != ""
	}

	if raw, ok := args["rest_responses"]; ok && raw != nil {
		items, ok := raw.([]interface{})
		if !ok {
			if typed, okStrings := raw.([]string); okStrings {
				items = make([]interface{}, len(typed))
				for i, v := range typed {
					items[i] = v
				}
			} else {
				return input, fmt.Errorf("rest_responses must be an array of strings")
			}
		}
		if len(items) > wpsurface.MaxRESTResponses {
			return input, fmt.Errorf("rest_responses must contain at most %d captures", wpsurface.MaxRESTResponses)
		}
		for i, item := range items {
			s, isString := item.(string)
			if !isString {
				return input, fmt.Errorf("rest_responses[%d] must be a string", i)
			}
			if len(s) > wpsurface.MaxRESTBytes {
				return input, fmt.Errorf("rest_responses[%d] exceeds %d bytes", i, wpsurface.MaxRESTBytes)
			}
			if strings.TrimSpace(s) == "" {
				return input, fmt.Errorf("rest_responses[%d] must not be empty", i)
			}
			input.RESTResponses = append(input.RESTResponses, []byte(s))
			provided = true
		}
	}

	var err error
	if input.Readmes, provided, err = wordPressSurfaceCapturesArg(args["readmes"], "readmes", wpsurface.MaxReadmes, wpsurface.MaxReadmeBytes, provided); err != nil {
		return input, err
	}
	if input.Stylesheets, provided, err = wordPressSurfaceCapturesArg(args["stylesheets"], "stylesheets", wpsurface.MaxStylesheets, wpsurface.MaxStylesheetBytes, provided); err != nil {
		return input, err
	}
	if !provided {
		return input, fmt.Errorf("at least one of url, html, rest_responses, readmes or stylesheets is required")
	}
	advisories, err := wordPressSurfaceAdvisoriesArg(args["advisories"])
	if err != nil {
		return input, err
	}
	if len(advisories) > 0 {
		normalized, err := wpsurface.NormalizeAdvisories(advisories)
		if err != nil {
			return input, err
		}
		input.Advisories = normalized
	}
	return input, nil
}

func wordPressSurfaceAdvisoriesArg(raw interface{}) ([]wpsurface.Advisory, error) {
	if raw == nil {
		return nil, nil
	}
	items, ok := raw.([]interface{})
	if !ok {
		return nil, fmt.Errorf("advisories must be an array of objects")
	}
	if len(items) > wpsurface.MaxAdvisories {
		return nil, fmt.Errorf("advisories must contain at most %d entries", wpsurface.MaxAdvisories)
	}
	out := make([]wpsurface.Advisory, 0, len(items))
	for i, item := range items {
		obj, ok := item.(map[string]interface{})
		if !ok {
			return nil, fmt.Errorf("advisories[%d] must be an object", i)
		}
		allowed := map[string]bool{
			"id": true, "component": true, "kind": true, "introduced": true,
			"fixed": true, "affected_versions": true, "severity": true,
			"cwe": true, "references": true,
		}
		for key := range obj {
			if !allowed[key] {
				return nil, fmt.Errorf("advisories[%d] has unknown field %q", i, key)
			}
		}
		var advisory wpsurface.Advisory
		stringFields := []struct {
			name   string
			target *string
		}{
			{"id", &advisory.ID},
			{"component", &advisory.Component},
			{"kind", &advisory.Kind},
			{"introduced", &advisory.Introduced},
			{"fixed", &advisory.Fixed},
			{"severity", &advisory.Severity},
			{"cwe", &advisory.CWE},
		}
		for _, field := range stringFields {
			value, present := obj[field.name]
			if !present || value == nil {
				continue
			}
			s, isString := value.(string)
			if !isString {
				return nil, fmt.Errorf("advisories[%d].%s must be a string", i, field.name)
			}
			*field.target = s
		}
		for _, required := range []string{"id", "component", "kind"} {
			if _, present := obj[required]; !present {
				return nil, fmt.Errorf("advisories[%d].%s is required", i, required)
			}
		}
		var err error
		if advisory.AffectedVersions, err = wordPressSurfaceStringListArg(obj["affected_versions"], fmt.Sprintf("advisories[%d].affected_versions", i), wpsurface.MaxAffectedVersions); err != nil {
			return nil, err
		}
		if advisory.References, err = wordPressSurfaceStringListArg(obj["references"], fmt.Sprintf("advisories[%d].references", i), wpsurface.MaxAdvisoryReferences); err != nil {
			return nil, err
		}
		out = append(out, advisory)
	}
	return out, nil
}

func wordPressSurfaceStringListArg(raw interface{}, field string, maxEntries int) ([]string, error) {
	if raw == nil {
		return nil, nil
	}
	var items []interface{}
	switch typed := raw.(type) {
	case []interface{}:
		items = typed
	case []string:
		items = make([]interface{}, len(typed))
		for i, v := range typed {
			items[i] = v
		}
	default:
		return nil, fmt.Errorf("%s must be an array of strings", field)
	}
	if len(items) > maxEntries {
		return nil, fmt.Errorf("%s must contain at most %d entries", field, maxEntries)
	}
	out := make([]string, 0, len(items))
	for i, item := range items {
		s, ok := item.(string)
		if !ok {
			return nil, fmt.Errorf("%s[%d] must be a string", field, i)
		}
		out = append(out, s)
	}
	return out, nil
}

func wordPressSurfaceCapturesArg(raw interface{}, name string, maxEntries, maxBytes int, provided bool) ([]wpsurface.Capture, bool, error) {
	if raw == nil {
		return nil, provided, nil
	}
	items, ok := raw.([]interface{})
	if !ok {
		return nil, provided, fmt.Errorf("%s must be an array of objects with slug and content", name)
	}
	if len(items) > maxEntries {
		return nil, provided, fmt.Errorf("%s must contain at most %d entries", name, maxEntries)
	}
	out := make([]wpsurface.Capture, 0, len(items))
	for i, item := range items {
		obj, ok := item.(map[string]interface{})
		if !ok {
			return nil, provided, fmt.Errorf("%s[%d] must be an object with slug and content", name, i)
		}
		for key := range obj {
			if key != "slug" && key != "content" {
				return nil, provided, fmt.Errorf("%s[%d] has unknown field %q (allowed: slug, content)", name, i, key)
			}
		}
		rawSlug, hasSlug := obj["slug"]
		slug, isString := rawSlug.(string)
		if !hasSlug || !isString {
			return nil, provided, fmt.Errorf("%s[%d].slug must be a string", name, i)
		}
		normalized, valid := wpsurface.NormalizeSlug(slug)
		if !valid {
			return nil, provided, fmt.Errorf("%s[%d].slug must be 1-64 letters (normalized to lowercase), digits, dots, underscores or hyphens without '..'", name, i)
		}
		rawContent, hasContent := obj["content"]
		content, isString := rawContent.(string)
		if !hasContent || !isString {
			return nil, provided, fmt.Errorf("%s[%d].content must be a string", name, i)
		}
		if content == "" {
			return nil, provided, fmt.Errorf("%s[%d].content must not be empty", name, i)
		}
		if len(content) > maxBytes {
			return nil, provided, fmt.Errorf("%s[%d].content exceeds %d bytes", name, i, maxBytes)
		}
		out = append(out, wpsurface.Capture{Slug: normalized, Body: []byte(content)})
		provided = true
	}
	return out, provided, nil
}
