package mcp

import (
	"net/url"
	"regexp"
	"sort"
	"strings"

	"kestrel/internal/config"
)

var externalMCPErrorURLPattern = regexp.MustCompile(`https?://[^\s"'<>]+`)

// sanitizeExternalMCPErrorMessage removes credentials and expanded placeholder
// values from external MCP errors before they are stored or returned. Runtime
// client configs contain secrets expanded from ${VAR} placeholders, and
// transport errors can echo URLs, arguments, environment values, or headers.
func sanitizeExternalMCPErrorMessage(serverCfg config.ExternalMCPServerConfig, message string) string {
	if message == "" {
		return message
	}
	runtimeCfg := runtimeExternalMCPServerConfig(serverCfg)

	// Redact URL-shaped substrings first so query credentials, fragments and
	// userinfo are hidden even when net/http rewrites part of the URL.
	message = externalMCPErrorURLPattern.ReplaceAllStringFunc(message, redactExternalMCPURLValue)

	replacements := make(map[string]string)
	addReplacement := func(value, replacement string) {
		// Very short values (e.g. DEBUG=1) are not treated as secrets and
		// replacing them would corrupt otherwise useful diagnostics.
		if len(strings.TrimSpace(value)) < 4 || value == replacement {
			return
		}
		replacements[value] = replacement
	}

	for _, cfg := range []config.ExternalMCPServerConfig{serverCfg, runtimeCfg} {
		if cfg.URL != "" {
			addURLSecrets(cfg.URL, addReplacement)
		}
		for _, arg := range cfg.Args {
			addReplacement(arg, "***")
		}
		for _, value := range cfg.Env {
			addReplacement(value, "***")
		}
		for _, value := range cfg.Headers {
			addReplacement(value, "***")
		}
	}

	values := make([]string, 0, len(replacements))
	for value := range replacements {
		values = append(values, value)
	}
	sort.Slice(values, func(i, j int) bool {
		if len(values[i]) != len(values[j]) {
			return len(values[i]) > len(values[j])
		}
		return values[i] < values[j]
	})
	for _, value := range values {
		message = strings.ReplaceAll(message, value, replacements[value])
	}
	return message
}

func addURLSecrets(raw string, add func(string, string)) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return
	}
	if parsed.User != nil {
		add(parsed.User.Username(), "***")
		if password, ok := parsed.User.Password(); ok {
			add(password, "***")
		}
	}
	for _, values := range parsed.Query() {
		for _, value := range values {
			add(value, "***")
		}
	}
	add(parsed.Fragment, "***")
}

func redactExternalMCPURLValue(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return raw
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return "***"
	}
	changed := false
	if parsed.User != nil {
		parsed.User = url.User("***")
		changed = true
	}
	if parsed.RawQuery != "" {
		query := parsed.Query()
		for key := range query {
			query[key] = []string{"***"}
		}
		parsed.RawQuery = query.Encode()
		changed = true
	}
	if parsed.Fragment != "" {
		parsed.Fragment = "***"
		changed = true
	}
	if !changed {
		return raw
	}
	return parsed.String()
}
