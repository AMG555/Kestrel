// Package mailer delivers one alert per finding over SMTP.
//
// It exists because a webhook is not always available: a small team may have a
// mail server and no receiver endpoint, and a critical finding should still
// leave the machine. The channel is deliberately narrow — one plain-text
// message per finding at or above a configured severity — so it is easy to
// audit and cannot leak a report to an unintended recipient.
//
// A delivery never affects the finding: the caller runs it in the background,
// a failure is logged and dropped, and nothing is retried. SMTP is a
// notification channel, not a system of record; the findings store is.
package mailer

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/smtp"
	"strconv"
	"strings"
	"time"

	"kestrel/internal/database"
	"kestrel/internal/webhook"

	"go.uber.org/zap"
)

// Config is the resolved channel settings. Port, Security and Timeout must be
// normalized by the caller (config.EmailConfig.WithDefaults does this for the
// YAML path).
type Config struct {
	Enabled     bool
	Host        string
	Port        int
	Username    string
	Password    string
	From        string
	To          []string
	MinSeverity string
	Security    string
	Timeout     time.Duration
}

// Mailer sends finding alerts over one SMTP server. A zero or disabled Mailer
// drops every notification, so a caller never has to nil-check.
type Mailer struct {
	cfg    Config
	logger *zap.Logger
	// now is injectable so a test can assert on the Date header.
	now func() time.Time
}

// New builds the channel. Settings that could never deliver (no host, no
// recipients) leave it disabled and log why, because a notification channel
// that silently does nothing is worse than one that was never configured.
func New(cfg Config, logger *zap.Logger) *Mailer {
	m := &Mailer{cfg: cfg, logger: logger, now: time.Now}
	if !cfg.Enabled {
		return m
	}
	if strings.TrimSpace(cfg.Host) == "" || strings.TrimSpace(cfg.From) == "" || len(cfg.To) == 0 {
		if logger != nil {
			logger.Warn("email alerts enabled but incomplete; channel disabled",
				zap.Bool("host_set", strings.TrimSpace(cfg.Host) != ""),
				zap.Bool("from_set", strings.TrimSpace(cfg.From) != ""),
				zap.Int("recipients", len(cfg.To)),
			)
		}
		m.cfg.Enabled = false
		return m
	}
	if cfg.Security == "none" && cfg.Username != "" && !isLoopbackHost(cfg.Host) && logger != nil {
		// Defense in depth: config validation already refuses this, but a
		// channel built directly from code must not quietly send a password in
		// the clear either.
		logger.Warn("refusing email channel: plaintext SMTP with credentials", zap.String("host", cfg.Host))
		m.cfg.Enabled = false
	}
	return m
}

// Enabled reports whether a notification would attempt a delivery.
func (m *Mailer) Enabled() bool {
	return m != nil && m.cfg.Enabled
}

// MinSeverity returns the configured threshold, for logging.
func (m *Mailer) MinSeverity() string {
	if m == nil {
		return ""
	}
	return m.cfg.MinSeverity
}

// NotifyVulnerability sends one alert for a finding at or above the configured
// severity. Findings below it are silently skipped — that is the point of the
// threshold, not an error.
//
// The caller is expected to run this in the background; it blocks on the SMTP
// conversation for at most the configured timeout.
func (m *Mailer) NotifyVulnerability(v *database.Vulnerability) {
	if !m.Enabled() || v == nil {
		return
	}
	if !webhook.ShouldAlert(v.Severity, m.cfg.MinSeverity) {
		return
	}
	subject, body := Message(v)
	ctx, cancel := context.WithTimeout(context.Background(), m.cfg.Timeout)
	defer cancel()
	if err := m.Send(ctx, subject, body); err != nil {
		if m.logger != nil {
			m.logger.Warn("failed to deliver finding alert by email",
				zap.String("vulnerability_id", v.ID),
				zap.String("severity", v.Severity),
				zap.Int("recipients", len(m.cfg.To)),
				zap.Error(err),
			)
		}
		return
	}
	if m.logger != nil {
		m.logger.Info("delivered finding alert by email",
			zap.String("vulnerability_id", v.ID),
			zap.String("severity", v.Severity),
			zap.Int("recipients", len(m.cfg.To)),
		)
	}
}

// Message renders the subject and plain-text body for a finding. It is
// exported so a test (and an operator previewing the channel) can see exactly
// what would be sent without a server.
func Message(v *database.Vulnerability) (subject, body string) {
	severity := strings.ToUpper(strings.TrimSpace(v.Severity))
	subject = fmt.Sprintf("[Kestrel] %s finding: %s", severity, v.Title)

	var b strings.Builder
	fmt.Fprintf(&b, "Kestrel recorded a %s severity finding.\n\n", strings.ToLower(severity))
	fmt.Fprintf(&b, "Title:    %s\n", v.Title)
	fmt.Fprintf(&b, "Severity: %s\n", severity)
	if target := strings.TrimSpace(v.Target); target != "" {
		fmt.Fprintf(&b, "Target:   %s\n", target)
	}
	if v.Type != "" {
		fmt.Fprintf(&b, "Type:     %s\n", v.Type)
	}
	fmt.Fprintf(&b, "Recorded: %s\n", v.CreatedAt.UTC().Format(time.RFC3339))
	if v.ProjectID != "" {
		fmt.Fprintf(&b, "Project:  %s\n", v.ProjectID)
	}
	b.WriteString("\n")
	if desc := strings.TrimSpace(v.Description); desc != "" {
		b.WriteString(desc)
		b.WriteString("\n\n")
	}
	if impact := strings.TrimSpace(v.Impact); impact != "" {
		b.WriteString("Impact:\n")
		b.WriteString(impact)
		b.WriteString("\n\n")
	}
	if rec := strings.TrimSpace(v.Recommendation); rec != "" {
		b.WriteString("Recommendation:\n")
		b.WriteString(rec)
		b.WriteString("\n\n")
	}
	b.WriteString("This is a notification, not a proof of exploitability. Confirm the finding\n")
	b.WriteString("before acting on it. Open Kestrel for the evidence, reproduction steps and\n")
	b.WriteString("retest notes.\n")
	return subject, b.String()
}

// Send performs one SMTP conversation. It refuses to proceed when a header
// contains a line break (header injection), when STARTTLS was configured but
// the server does not offer it, and when credentials are configured but AUTH is
// not offered — all three are misconfigurations that must not degrade silently.
func (m *Mailer) Send(ctx context.Context, subject, body string) error {
	if !m.Enabled() {
		return errors.New("email channel is disabled")
	}
	if err := validateHeaders(m.cfg.From, m.cfg.To, subject); err != nil {
		return err
	}

	addr := net.JoinHostPort(m.cfg.Host, strconv.Itoa(m.cfg.Port))
	dialer := &net.Dialer{Timeout: m.cfg.Timeout}
	var (
		conn net.Conn
		err  error
	)
	if m.cfg.Security == "implicit" {
		conn, err = (&tls.Dialer{
			NetDialer: dialer,
			Config:    &tls.Config{ServerName: m.cfg.Host, MinVersion: tls.VersionTLS12},
		}).DialContext(ctx, "tcp", addr)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("connect to %s: %w", addr, err)
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	client, err := smtp.NewClient(conn, m.cfg.Host)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("smtp greeting from %s: %w", addr, err)
	}
	defer func() { _ = client.Close() }()

	if m.cfg.Security == "starttls" {
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return errors.New("smtp server does not offer STARTTLS; refusing to send in the clear")
		}
		if err := client.StartTLS(&tls.Config{ServerName: m.cfg.Host, MinVersion: tls.VersionTLS12}); err != nil {
			return fmt.Errorf("starttls: %w", err)
		}
	}
	if m.cfg.Username != "" {
		if ok, _ := client.Extension("AUTH"); !ok {
			return errors.New("smtp server does not offer AUTH but a username is configured")
		}
		if err := client.Auth(smtp.PlainAuth("", m.cfg.Username, m.cfg.Password, m.cfg.Host)); err != nil {
			return fmt.Errorf("authenticate: %w", err)
		}
	}
	if err := client.Mail(m.cfg.From); err != nil {
		return fmt.Errorf("MAIL FROM: %w", err)
	}
	for _, rcpt := range m.cfg.To {
		if err := client.Rcpt(rcpt); err != nil {
			return fmt.Errorf("RCPT TO %s: %w", rcpt, err)
		}
	}
	writer, err := client.Data()
	if err != nil {
		return fmt.Errorf("DATA: %w", err)
	}
	if _, err := writer.Write(m.render(subject, body)); err != nil {
		_ = writer.Close()
		return fmt.Errorf("write message: %w", err)
	}
	if err := writer.Close(); err != nil {
		return fmt.Errorf("finish message: %w", err)
	}
	if err := client.Quit(); err != nil {
		return fmt.Errorf("quit: %w", err)
	}
	return nil
}

// render builds the RFC 5322 message. Every header value is sanitized and the
// subject is encoded, so a finding title containing a colon, a newline or a
// non-ASCII character cannot corrupt the headers.
func (m *Mailer) render(subject, body string) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "From: %s\r\n", sanitizeHeader(m.cfg.From))
	fmt.Fprintf(&b, "To: %s\r\n", sanitizeHeader(strings.Join(m.cfg.To, ", ")))
	fmt.Fprintf(&b, "Subject: %s\r\n", encodeSubject(subject))
	fmt.Fprintf(&b, "Date: %s\r\n", m.now().UTC().Format(time.RFC1123Z))
	fmt.Fprintf(&b, "Message-ID: <%s@kestrel>\r\n", messageID(m.now()))
	b.WriteString("MIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: text/plain; charset=utf-8\r\n")
	b.WriteString("Content-Transfer-Encoding: 8bit\r\n")
	b.WriteString("\r\n")
	b.WriteString(normalizeNewlines(body))
	return []byte(b.String())
}

func validateHeaders(from string, to []string, subject string) error {
	for _, addr := range append([]string{from}, to...) {
		if strings.ContainsAny(addr, "\r\n") {
			return fmt.Errorf("email address %q contains a line break", addr)
		}
		if !strings.Contains(addr, "@") {
			return fmt.Errorf("email address %q is not an address", addr)
		}
	}
	if strings.ContainsAny(subject, "\r\n") {
		return errors.New("email subject contains a line break")
	}
	return nil
}

// sanitizeHeader removes the line breaks that would let a value become extra
// headers.
func sanitizeHeader(s string) string {
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", "")
	return strings.TrimSpace(s)
}

// encodeSubject encodes a non-ASCII subject, and leaves a plain one readable.
func encodeSubject(s string) string {
	s = sanitizeHeader(s)
	if s == "" {
		return "Kestrel alert"
	}
	return mime.QEncoding.Encode("utf-8", s)
}

func normalizeNewlines(body string) string {
	body = strings.ReplaceAll(body, "\r\n", "\n")
	return strings.ReplaceAll(body, "\n", "\r\n")
}

func messageID(t time.Time) string {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return strconv.FormatInt(t.UnixNano(), 36)
	}
	return hex.EncodeToString(buf)
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}
