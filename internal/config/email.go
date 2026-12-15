package config

import (
	"fmt"
	"net"
	"strings"
)

// Email defaults. 587 is the submission port every provider documents, and
// STARTTLS is the only mode where credentials are not sent in the clear.
const (
	DefaultSMTPPort         = 587
	DefaultEmailMinSeverity = "high"
	DefaultEmailSecurity    = "starttls"
	DefaultEmailTimeoutSecs = 10
)

// WithDefaults fills the SMTP settings that have an obvious right answer, so a
// minimal config (`enabled: true`, host, from, to, password) works. It never
// enables the channel.
func (c EmailConfig) WithDefaults() EmailConfig {
	c.Host = strings.TrimSpace(c.Host)
	c.Username = strings.TrimSpace(c.Username)
	c.From = strings.TrimSpace(c.From)
	c.PasswordFile = strings.TrimSpace(c.PasswordFile)
	if c.Port <= 0 {
		c.Port = DefaultSMTPPort
	}
	if strings.TrimSpace(c.Security) == "" {
		c.Security = DefaultEmailSecurity
	}
	c.Security = strings.ToLower(strings.TrimSpace(c.Security))
	if strings.TrimSpace(c.MinSeverity) == "" {
		c.MinSeverity = DefaultEmailMinSeverity
	}
	c.MinSeverity = strings.ToLower(strings.TrimSpace(c.MinSeverity))
	if c.TimeoutSeconds <= 0 {
		c.TimeoutSeconds = DefaultEmailTimeoutSecs
	}
	to := make([]string, 0, len(c.To))
	for _, addr := range c.To {
		if trimmed := strings.TrimSpace(addr); trimmed != "" {
			to = append(to, trimmed)
		}
	}
	c.To = to
	return c
}

// Validate reports a configuration that could never deliver an alert. It is
// run before the channel is built, so a typo is a start-up warning naming the
// field rather than a silent absence of alerts.
func (c EmailConfig) Validate() error {
	if !c.Enabled {
		return nil
	}
	if c.Host == "" {
		return fmt.Errorf("email.host is required when email alerts are enabled")
	}
	if _, err := net.LookupPort("tcp", fmt.Sprintf("%d", c.Port)); err != nil {
		return fmt.Errorf("email.port %d is not a valid TCP port", c.Port)
	}
	if c.From == "" {
		return fmt.Errorf("email.from is required when email alerts are enabled")
	}
	if len(c.To) == 0 {
		return fmt.Errorf("email.to needs at least one recipient when email alerts are enabled")
	}
	switch c.Security {
	case "starttls", "implicit", "none":
	default:
		return fmt.Errorf("email.security %q is not one of starttls, implicit or none", c.Security)
	}
	switch c.MinSeverity {
	case "critical", "high", "medium", "low", "info":
	default:
		return fmt.Errorf("email.min_severity %q is not one of critical, high, medium, low or info", c.MinSeverity)
	}
	// Sending a password over an unencrypted connection would expose it to
	// every hop. A local relay on loopback is the one case where that is
	// normal (a mail transfer agent that only accepts local mail).
	if c.Security == "none" && c.Username != "" && !isLoopbackHost(c.Host) {
		return fmt.Errorf("email.security none would send credentials in the clear to %s; use starttls or implicit", c.Host)
	}
	for _, addr := range append([]string{c.From}, c.To...) {
		if strings.ContainsAny(addr, "\r\n") {
			return fmt.Errorf("email address %q contains a line break", addr)
		}
		if !strings.Contains(addr, "@") {
			return fmt.Errorf("email address %q is not an address", addr)
		}
	}
	return nil
}

// isLoopbackHost reports whether host is a loopback literal or localhost.
func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}
