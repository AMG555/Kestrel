package mcp

import (
	"fmt"
	"net/url"
	"os/exec"
	"sort"
	"strings"

	"kestrel/internal/config"
)

// ExternalMCPReadinessNote is the honest posture statement attached to
// readiness reports: external tool federation is operator-configured, and the
// built-in tool count is not a bundled scanner suite.
const ExternalMCPReadinessNote = "External MCP tools require operator-configured servers, a successful connection, and global mcp:external:execute scope; built-in tools are native Go probes and management tools, not a bundled scanner suite."

// ExternalMCPIssue describes one configuration problem that would prevent an
// enabled external MCP server from starting or serving tools.
type ExternalMCPIssue struct {
	Server      string `json:"server"`
	Transport   string `json:"transport,omitempty"`
	Message     string `json:"message"`
	Remediation string `json:"remediation,omitempty"`
}

// ExternalMCPReadiness summarizes the configured external MCP fleet and any
// local prerequisites (stdio command in PATH, valid http/sse URL) that are
// missing for enabled servers. It performs no network dialing.
type ExternalMCPReadiness struct {
	Total    int                `json:"total"`
	Enabled  int                `json:"enabled"`
	Disabled int                `json:"disabled"`
	Issues   []ExternalMCPIssue `json:"issues,omitempty"`
	Note     string             `json:"note"`
}

// InspectExternalMCPReadiness checks configured external MCP servers without
// starting them. Disabled servers are counted but not diagnosed; enabled
// servers get deterministic, operator-actionable issue messages.
func InspectExternalMCPReadiness(servers map[string]config.ExternalMCPServerConfig) ExternalMCPReadiness {
	readiness := ExternalMCPReadiness{Total: len(servers), Note: ExternalMCPReadinessNote}
	names := make([]string, 0, len(servers))
	for name := range servers {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		srv := servers[name]
		if srv.Disabled || !srv.ExternalMCPEnable {
			readiness.Disabled++
			continue
		}
		readiness.Enabled++
		transport := strings.ToLower(strings.TrimSpace(srv.GetTransportType()))
		addIssue := func(message, remediation string) {
			readiness.Issues = append(readiness.Issues, ExternalMCPIssue{
				Server:      name,
				Transport:   transport,
				Message:     message,
				Remediation: remediation,
			})
		}
		switch transport {
		case "":
			addIssue("missing transport configuration", "set command (stdio) or url plus type (http/sse)")
		case "stdio":
			command := strings.TrimSpace(srv.Command)
			if command == "" {
				addIssue("stdio transport requires command", "set external_mcp.servers."+name+".command")
				continue
			}
			if _, err := exec.LookPath(command); err != nil {
				addIssue(fmt.Sprintf("stdio command %q not found in PATH", command), "install the command or fix external_mcp.servers."+name+".command, and ensure the server process environment has it on PATH")
			}
		case "http", "sse":
			rawURL := strings.TrimSpace(srv.URL)
			if rawURL == "" {
				addIssue(transport+" transport requires url", "set external_mcp.servers."+name+".url")
				continue
			}
			u, err := url.Parse(rawURL)
			if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
				addIssue(fmt.Sprintf("invalid %s url %q", transport, rawURL), "set an absolute http:// or https:// URL in external_mcp.servers."+name+".url")
			}
		default:
			addIssue(fmt.Sprintf("unsupported transport %q", transport), "use type http, sse or stdio in external_mcp.servers."+name)
		}
	}
	return readiness
}
