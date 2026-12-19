package app

import (
	"context"
	"fmt"
	"strings"
	"time"

	"kestrel/internal/config"
	"kestrel/internal/jwtanalyze"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"

	"go.uber.org/zap"
)

// registerJWTAnalysisTools registers the opt-in passive JWT/JWS capture
// inspector. Off by default: unless jwt_analysis.enabled is true no tool is
// registered. The tool is local only, never verifies a signature, cracks a
// secret, fetches a key URL or sends a network request, and never returns the
// raw token or signature. Results are leads, never findings or coverage.
func registerJWTAnalysisTools(mcpServer *mcp.Server, cfg *config.Config, logger *zap.Logger) {
	if mcpServer == nil || cfg == nil || !cfg.JWTAnalysis.Enabled {
		if logger != nil {
			logger.Debug("jwt analysis tool not registered (not enabled)")
		}
		return
	}

	mcpServer.RegisterTool(mcp.Tool{
		Name: builtin.ToolAnalyzeJWTCapture,
		Description: "Passive, local-only inspection of a caller-supplied compact JWT/JWS token (at most 16 KiB; an optional leading 'Bearer ' is accepted). " +
			"Base64url-decodes the header and payload to report algorithm family, safe header fields (alg/typ/cty/kid/crit), header parameter names, key-material/remote-key presence with NO fetch, sanitized standard claims and timestamps, and bounded scalar claims. " +
			"NEVER verifies the signature, cracks a secret, fetches key URLs or sends any network request; the raw token and signature are never returned. " +
			"Claim values whose names look like credentials or personal data (password, secret, token, key, cookie, email, card, ssn, etc.) are omitted; URL-like values have userinfo, query and fragment stripped. " +
			"Reports deterministic review leads (alg none/missing/unknown, empty signature, embedded key or remote key reference, crit, suspicious kid, duplicate top-level JSON keys, sensitive claim names, expiration/lifetime issues). " +
			"Leads are not proof of a vulnerability: a token payload is untrusted until server-side validation is observed. Verify through scoped testing and evidence binding.",
		ShortDescription: "Passive local JWT capture inspection and redacted claim/lead extraction",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"token": map[string]interface{}{
					"type":        "string",
					"description": "Compact JWT/JWS token to inspect (at most 16384 bytes); an optional leading 'Bearer ' prefix is accepted. It is decoded only and never sent anywhere.",
				},
				"reference_time": map[string]interface{}{
					"type":        "string",
					"description": "Optional RFC3339 timestamp used to evaluate exp/nbf time status (default: current server time). Pass it for deterministic replay.",
				},
			},
			"required": []string{"token"},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		raw, ok := args["token"]
		if !ok || raw == nil {
			return textResult("error: token is required", true), nil
		}
		token, isString := raw.(string)
		if !isString {
			return textResult("error: token must be a string", true), nil
		}
		if strings.TrimSpace(token) == "" {
			return textResult("error: token is required", true), nil
		}
		if len(strings.TrimSpace(token)) > jwtanalyze.MaxTokenBytes {
			return textResult(fmt.Sprintf("error: token exceeds %d bytes", jwtanalyze.MaxTokenBytes), true), nil
		}

		referenceTime := time.Now().UTC()
		if rawRef, exists := args["reference_time"]; exists && rawRef != nil {
			refString, isString := rawRef.(string)
			if !isString {
				return textResult("error: reference_time must be an RFC3339 string", true), nil
			}
			parsed, err := time.Parse(time.RFC3339, strings.TrimSpace(refString))
			if err != nil {
				return textResult("error: reference_time must be an RFC3339 timestamp", true), nil
			}
			referenceTime = parsed.UTC()
		}

		result, err := jwtanalyze.Analyze(jwtanalyze.Input{Token: token, ReferenceTime: referenceTime})
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		payload := map[string]interface{}{
			"provenance":           "caller_supplied_jwt_capture",
			"machine_observed":     false,
			"network_request_made": false,
			"signature_verified":   false,
			"evaluated_at":         referenceTime.UTC().Format(time.RFC3339),
			"token_bytes":          result.TokenBytes,
			"signature_present":    result.SignaturePresent,
			"signature_bytes":      result.SignatureBytes,
			"time_status":          result.TimeStatus,
			"truncated":            result.Truncated,
			"counts": map[string]interface{}{
				"header_parameters":     len(result.Header.ParameterNames),
				"claims":                len(result.Claims),
				"sensitive_claim_names": len(result.SensitiveClaimNames),
				"leads":                 len(result.Leads),
			},
			"header":                result.Header,
			"claims":                result.Claims,
			"standard_claims":       result.StandardClaims,
			"sensitive_claim_names": result.SensitiveClaimNames,
			"leads":                 result.Leads,
			"notes": []string{
				"Local base64url decode and JSON inspection only: no signature verification, no key cracking, no key-URL fetch and no network request was made. The signature and raw token are never returned.",
				"Decoded header parameters and claims are untrusted attacker-controlled data until server-side validation is observed. Leads (alg none, key references, duplicate JSON keys, time/lifetime issues, sensitive claim names) are review hints, not proof of a vulnerability and never create findings or affect coverage.",
				"Values of claims with credential- or PII-shaped names are omitted. Other scalar values are bounded and control-stripped, URL-like values lose userinfo/query/fragment, and object/array values are summarized by type only. Use reference_time for deterministic time-status replay; tokens are capped at 16384 bytes and analysis output is bounded.",
			},
		}
		return compactJSONResult(payload, false), nil
	})
}
