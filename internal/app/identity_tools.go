package app

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"kestrel/internal/authsession"
	"kestrel/internal/config"
	"kestrel/internal/database"
	"kestrel/internal/identitytest"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"

	"go.uber.org/zap"
)

// reservedAnonymousIdentity names the unauthenticated baseline identity that is
// always available to compare_identity_access without configuring credentials.
const reservedAnonymousIdentity = "anonymous"

// registerIdentityTestingTools registers the opt-in multi-identity access
// comparison tool. Off by default: unless identity_testing.enabled is true no
// tool exists and no request is made. A comparison requires the current
// conversation to be bound to a project, enforces the project scope_json
// allowlist, and refuses private or loopback destinations unless
// identity_testing.allow_private is explicitly set. Configured credentials are
// read at call time and never returned in tool output.
func registerIdentityTestingTools(mcpServer *mcp.Server, db *database.DB, cfg *config.Config, logger *zap.Logger) {
	if mcpServer == nil || db == nil || cfg == nil || !cfg.IdentityTesting.Enabled {
		if logger != nil {
			logger.Debug("identity testing tools not registered (not enabled)")
		}
		return
	}

	tool := mcp.Tool{
		Name: builtin.ToolCompareIdentityAccess,
		Description: "Compare how two or more configured identities are treated on the same read-only HTTP request. " +
			"Sends one GET (or HEAD) request per requested identity through a fail-closed, DNS-pinned project-scope client (no proxies, redirects not followed) and returns bounded response metadata (status, content type, redirect location, body size, body SHA-256, short text preview) plus a descriptive machine-observed comparison: success_differs, identical_success, different_success_responses, identical_failure, different_failure_responses or request_error. " +
			"Identities are referenced by configured profile name; the reserved identity anonymous sends no credentials. Cookie sessions come from `kestrel auth login -auth-state <file>` and headers from configuration, and credential values are never returned or logged. " +
			"This is a lead generator for broken access control, IDOR and BOLA testing, not a vulnerability verdict: differing responses can be benign, and only an operator or agent that understands the intended access policy can decide what a difference means. It never submits forms, mutates state or records findings. Requires the current conversation to be bound to a project.",
		ShortDescription: "Compare access to one URL across configured identities",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"url": map[string]interface{}{
					"type":        "string",
					"description": "Absolute http/https URL in project scope to request as each identity. Must not contain userinfo credentials.",
				},
				"method": map[string]interface{}{
					"type":        "string",
					"description": "Optional HTTP method: GET (default) or HEAD. Any other method is refused because the comparison is read-only.",
				},
				"identities": map[string]interface{}{
					"type":        "array",
					"items":       map[string]interface{}{"type": "string"},
					"description": "Two to four identity names: configured profile names and/or the reserved unauthenticated identity \"anonymous\".",
				},
			},
			"required": []string{"url", "identities"},
		},
	}

	mcpServer.RegisterTool(tool, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		projectID, _, err := testCoverageProject(db, ctx)
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		rawURL := strings.TrimSpace(strArg(args, "url"))
		if rawURL == "" {
			return textResult("error: url is required (http or https)", true), nil
		}
		names, err := identityNamesArg(args)
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		if len(names) < 2 {
			return textResult("error: at least two identities are required for a comparison", true), nil
		}
		if len(names) > identitytest.MaxIdentities {
			return textResult(fmt.Sprintf("error: at most %d identities are allowed per comparison", identitytest.MaxIdentities), true), nil
		}
		proj, err := db.GetProject(projectID)
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		profiles, err := resolveIdentityProfiles(cfg, names)
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		result, err := identitytest.Compare(ctx, identitytest.Options{
			ScopeJSON:    proj.ScopeJSON,
			URL:          rawURL,
			Method:       strArg(args, "method"),
			Identities:   profiles,
			AllowPrivate: cfg.IdentityTesting.AllowPrivate,
			Timeout:      time.Duration(cfg.IdentityTesting.EffectiveTimeoutSeconds()) * time.Second,
			MaxBodyBytes: cfg.IdentityTesting.EffectiveMaxBodyBytes(),
		})
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		if logger != nil {
			logger.Info("identity access comparison observed",
				zap.String("project_id", projectID),
				zap.String("method", result.Method),
				zap.Int("identities", len(result.Identities)),
				zap.String("observation", result.Comparison.Observation),
			)
		}
		payload := map[string]interface{}{
			"project_id":  projectID,
			"url":         result.URL,
			"method":      result.Method,
			"observed_at": result.ObservedAt,
			"identities":  result.Identities,
			"comparison":  result.Comparison,
			"limits": map[string]interface{}{
				"max_body_bytes":  cfg.IdentityTesting.EffectiveMaxBodyBytes(),
				"timeout_seconds": cfg.IdentityTesting.EffectiveTimeoutSeconds(),
				"allow_private":   cfg.IdentityTesting.AllowPrivate,
				"max_identities":  identitytest.MaxIdentities,
				"read_only":       true,
			},
			"notes": result.Notes,
		}
		return jsonResult(payload, false), nil
	})
}

func identityNamesArg(args map[string]interface{}) ([]string, error) {
	raw, ok := args["identities"]
	if !ok || raw == nil {
		return nil, nil
	}
	if single, ok := raw.(string); ok {
		single = strings.TrimSpace(single)
		if single == "" {
			return nil, nil
		}
		return []string{single}, nil
	}
	values, err := stringSliceArg(raw)
	if err != nil {
		return nil, fmt.Errorf("identities: %w", err)
	}
	out := make([]string, 0, len(values))
	for _, value := range values {
		if v := strings.TrimSpace(value); v != "" {
			out = append(out, v)
		}
	}
	return out, nil
}

// resolveIdentityProfiles turns requested identity names into request profiles
// by reading configured cookie-session files fresh and copying configured
// headers. Credential values stay in the returned Profile values and are never
// included in errors or output.
func resolveIdentityProfiles(cfg *config.Config, names []string) ([]identitytest.Profile, error) {
	out := make([]identitytest.Profile, 0, len(names))
	for _, name := range names {
		if name == reservedAnonymousIdentity {
			if cfg != nil {
				if _, configured := cfg.IdentityTesting.Profiles[name]; configured {
					return nil, fmt.Errorf("identity name %q is reserved for the unauthenticated baseline; rename the configured profile", name)
				}
			}
			out = append(out, identitytest.Profile{Name: name})
			continue
		}
		profileCfg, ok := cfg.IdentityTesting.Profiles[name]
		if !ok {
			return nil, fmt.Errorf("identity %q is not configured (configured profiles: %s; the reserved identity %q is always available)", name, configuredIdentityNames(cfg), reservedAnonymousIdentity)
		}
		headers := make(map[string]string, len(profileCfg.Headers))
		for k, v := range profileCfg.Headers {
			headers[k] = v
		}
		if sessionFile := strings.TrimSpace(profileCfg.SessionFile); sessionFile != "" {
			sess, err := authsession.Load(sessionFile)
			if err != nil {
				return nil, fmt.Errorf("identity %q: saved session file is unavailable: %w", name, err)
			}
			if cookie := strings.TrimSpace(sess.CookieHeader()); cookie != "" {
				if existing := headers["Cookie"]; existing != "" {
					headers["Cookie"] = existing + "; " + cookie
				} else {
					headers["Cookie"] = cookie
				}
			}
		}
		if len(headers) == 0 {
			return nil, fmt.Errorf("identity %q has no configured credentials (set session_file, headers, or use the reserved identity %q)", name, reservedAnonymousIdentity)
		}
		out = append(out, identitytest.Profile{Name: name, Headers: headers})
	}
	return out, nil
}

func configuredIdentityNames(cfg *config.Config) string {
	if cfg == nil || len(cfg.IdentityTesting.Profiles) == 0 {
		return "none"
	}
	names := make([]string, 0, len(cfg.IdentityTesting.Profiles))
	for name := range cfg.IdentityTesting.Profiles {
		names = append(names, name)
	}
	sort.Strings(names)
	return strings.Join(names, ", ")
}
