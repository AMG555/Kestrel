package app

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"kestrel/internal/config"
	"kestrel/internal/discovery"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"
	"kestrel/internal/techfingerprint"

	"go.uber.org/zap"
)

const (
	techFingerprintMaxHeaders         = 200
	techFingerprintMaxHeaderValues    = 256
	techFingerprintMaxHeaderNameBytes = 256
	techFingerprintMaxHeaderValueArg  = 8192
)

// registerTechFingerprintTools registers the opt-in passive HTTP technology
// fingerprinting tool. Off by default: unless tech_fingerprint.enabled is true
// no tool is registered and no analysis is exposed. The tool is local only and
// makes no network request. When discovery is also enabled, crawl_surface
// attaches passive detections to the nodes it already fetched.
func registerTechFingerprintTools(mcpServer *mcp.Server, cfg *config.Config, logger *zap.Logger) {
	if mcpServer == nil || cfg == nil || !cfg.TechFingerprint.Enabled {
		if logger != nil {
			logger.Debug("tech fingerprint tool not registered (not enabled)")
		}
		return
	}

	mcpServer.RegisterTool(mcp.Tool{
		Name: builtin.ToolAnalyzeHTTPFingerprint,
		Description: "Passive, local-only technology fingerprinting of a supplied HTTP response capture. " +
			"Send NO network request: provide optional response headers (name -> string or array of strings), an optional URL whose path is inspected, and/or an optional body prefix (at most 512 KiB). " +
			"Returns deterministic passive detections in a closed category vocabulary (server, framework, language, cms, cdn, platform, frontend, library, analytics) with optional version, confidence and bounded evidence. " +
			"Only diagnostic response headers are read for evidence; Set-Cookie values are parsed for cookie names only and are never returned, and URL query strings, fragments and credentials are ignored. " +
			"Detections are rule-based hints and can be spoofed by the target: they are not proof that software or a version is present and never a vulnerability finding. " +
			"When discovery.enabled is also true, crawl_surface attaches the same passive hints to nodes it already fetched.",
		ShortDescription: "Passive local HTTP technology fingerprinting from a response capture",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"url": map[string]interface{}{
					"type":        "string",
					"description": "Optional request URL or path; only the path is inspected for framework markers. Query strings, fragments and credentials are ignored.",
				},
				"headers": map[string]interface{}{
					"type":        "object",
					"description": "Optional response headers mapping header name to a string or array of strings. Header names are case-insensitive; Set-Cookie values are never returned.",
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
				"body": map[string]interface{}{
					"type":        "string",
					"description": "Optional response body text prefix (maximum 524288 bytes); markers are matched against the first 512 KiB.",
				},
			},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		urlValue := strings.TrimSpace(strArg(args, "url"))
		headers, err := techFingerprintHeadersArg(args["headers"])
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		var body string
		if raw, ok := args["body"]; ok && raw != nil {
			s, isString := raw.(string)
			if !isString {
				return textResult("error: body must be a string", true), nil
			}
			body = s
		}
		if len(body) > techfingerprint.MaxBodyBytes {
			return textResult(fmt.Sprintf("error: body exceeds %d bytes; pass a prefix", techfingerprint.MaxBodyBytes), true), nil
		}
		if urlValue == "" && len(headers) == 0 && body == "" {
			return textResult("error: at least one of url, headers or body is required", true), nil
		}
		result := techfingerprint.Analyze(techfingerprint.Input{
			URL:     urlValue,
			Headers: headers,
			Body:    []byte(body),
		})
		payload := map[string]interface{}{
			"provenance":           "caller_supplied_capture",
			"machine_observed":     false,
			"network_request_made": false,
			"detection_count":      len(result.Detections),
			"detections":           result.Detections,
			"body_scanned_bytes":   result.BodyScannedBytes,
			"body_truncated":       result.BodyTruncated,
			"analyzer_truncated":   result.Truncated,
			"notes": []string{
				"Passive, rule-based hints from the supplied capture only; no network request was made. Servers and applications can emit arbitrary headers, so a detection is not proof of software or a version and is never a vulnerability finding.",
				"Only the URL path is inspected; query strings, fragments and credentials are ignored. Set-Cookie values are parsed for cookie names only and are never returned.",
			},
		}
		return jsonResult(payload, false), nil
	})
}

func techFingerprintHeadersArg(raw interface{}) (map[string][]string, error) {
	if raw == nil {
		return nil, nil
	}
	var source map[string][]string
	switch typed := raw.(type) {
	case map[string]interface{}:
		if len(typed) > techFingerprintMaxHeaders {
			return nil, fmt.Errorf("headers must contain at most %d entries", techFingerprintMaxHeaders)
		}
		source = make(map[string][]string, len(typed))
		for name, value := range typed {
			values, err := techFingerprintHeaderValues(value)
			if err != nil {
				return nil, fmt.Errorf("header %q: %w", name, err)
			}
			source[name] = values
		}
	case map[string]string:
		if len(typed) > techFingerprintMaxHeaders {
			return nil, fmt.Errorf("headers must contain at most %d entries", techFingerprintMaxHeaders)
		}
		source = make(map[string][]string, len(typed))
		for name, value := range typed {
			source[name] = []string{value}
		}
	default:
		return nil, fmt.Errorf("headers must be an object mapping header names to a string or array of strings")
	}

	out := make(map[string][]string, len(source))
	valueCount := 0
	for rawName, values := range source {
		name := strings.TrimSpace(rawName)
		if name == "" {
			return nil, fmt.Errorf("header name must not be empty")
		}
		if len(name) > techFingerprintMaxHeaderNameBytes {
			return nil, fmt.Errorf("header name exceeds %d bytes", techFingerprintMaxHeaderNameBytes)
		}
		for _, value := range values {
			if len(value) > techFingerprintMaxHeaderValueArg {
				return nil, fmt.Errorf("header %q value exceeds %d bytes", name, techFingerprintMaxHeaderValueArg)
			}
			if valueCount >= techFingerprintMaxHeaderValues {
				return nil, fmt.Errorf("headers must contain at most %d values", techFingerprintMaxHeaderValues)
			}
			out[name] = append(out[name], value)
			valueCount++
		}
	}
	return out, nil
}

func techFingerprintHeaderValues(raw interface{}) ([]string, error) {
	switch typed := raw.(type) {
	case string:
		return []string{typed}, nil
	case []string:
		return append([]string(nil), typed...), nil
	case []interface{}:
		out := make([]string, 0, len(typed))
		for _, item := range typed {
			s, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf("array values must be strings")
			}
			out = append(out, s)
		}
		return out, nil
	default:
		return nil, fmt.Errorf("value must be a string or array of strings")
	}
}

type technologySummary struct {
	Name       string   `json:"name"`
	Category   string   `json:"category"`
	Version    string   `json:"version,omitempty"`
	Confidence string   `json:"confidence"`
	NodeCount  int      `json:"node_count"`
	SampleURLs []string `json:"sample_urls,omitempty"`
}

func summarizeDiscoveryTechnologies(nodes []*discovery.Node) []technologySummary {
	byKey := make(map[string]*technologySummary)
	for _, node := range nodes {
		if node == nil || node.Attributes == nil {
			continue
		}
		detections, ok := node.Attributes["technologies"].([]techfingerprint.Detection)
		if !ok {
			continue
		}
		for _, detection := range detections {
			key := detection.Category + "\x00" + detection.Name
			summary, exists := byKey[key]
			if !exists {
				summary = &technologySummary{
					Name:       detection.Name,
					Category:   detection.Category,
					Version:    detection.Version,
					Confidence: detection.Confidence,
				}
				byKey[key] = summary
			}
			if summary.Version == "" && detection.Version != "" {
				summary.Version = detection.Version
			}
			if techFingerprintConfidenceRank(detection.Confidence) > techFingerprintConfidenceRank(summary.Confidence) {
				summary.Confidence = detection.Confidence
			}
			summary.NodeCount++
			if len(summary.SampleURLs) < 5 && !containsString(summary.SampleURLs, node.URL) {
				summary.SampleURLs = append(summary.SampleURLs, node.URL)
			}
		}
	}
	out := make([]technologySummary, 0, len(byKey))
	for _, summary := range byKey {
		out = append(out, *summary)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Category != out[j].Category {
			return out[i].Category < out[j].Category
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func techFingerprintConfidenceRank(confidence string) int {
	switch confidence {
	case techfingerprint.ConfidenceHigh:
		return 3
	case techfingerprint.ConfidenceMedium:
		return 2
	case techfingerprint.ConfidenceLow:
		return 1
	default:
		return 0
	}
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
