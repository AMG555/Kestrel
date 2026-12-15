package mailer

import (
	"bufio"
	"context"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"kestrel/internal/database"

	"go.uber.org/zap"
)

// fakeSMTP is a minimal SMTP server: enough of the dialog for net/smtp to
// complete a delivery, and nothing else. Every accepted message body is sent on
// a channel so a test can assert on the bytes that would have left the machine.
type fakeSMTP struct {
	addr      string
	messages  chan string
	envelopes chan string
	mu        sync.Mutex
	conns     []net.Conn
}

func startFakeSMTP(t *testing.T) *fakeSMTP {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	s := &fakeSMTP{
		addr:      ln.Addr().String(),
		messages:  make(chan string, 8),
		envelopes: make(chan string, 8),
	}
	t.Cleanup(func() {
		_ = ln.Close()
		s.mu.Lock()
		for _, c := range s.conns {
			_ = c.Close()
		}
		s.mu.Unlock()
	})
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.conns = append(s.conns, conn)
			s.mu.Unlock()
			go s.handle(conn)
		}
	}()
	return s
}

func (s *fakeSMTP) handle(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	reader := bufio.NewReader(conn)
	write := func(line string) { _, _ = conn.Write([]byte(line + "\r\n")) }
	write("220 fake ESMTP")

	var envelope strings.Builder
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		upper := strings.ToUpper(line)
		switch {
		case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"):
			write("250-fake")
			write("250 OK")
		case strings.HasPrefix(upper, "MAIL FROM"), strings.HasPrefix(upper, "RCPT TO"):
			envelope.WriteString(line)
			envelope.WriteString("\n")
			write("250 OK")
		case upper == "DATA":
			write("354 End data with <CR><LF>.<CR><LF>")
			var body strings.Builder
			for {
				dataLine, derr := reader.ReadString('\n')
				if derr != nil {
					return
				}
				trimmed := strings.TrimRight(dataLine, "\r\n")
				if trimmed == "." {
					break
				}
				body.WriteString(dataLine)
			}
			write("250 OK")
			s.envelopes <- envelope.String()
			s.messages <- body.String()
		case upper == "QUIT":
			write("221 Bye")
			return
		default:
			write("250 OK")
		}
	}
}

func hostPort(t *testing.T, addr string) (string, int) {
	t.Helper()
	host, portText, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("split %q: %v", addr, err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatalf("port %q: %v", portText, err)
	}
	return host, port
}

func testMailer(t *testing.T, s *fakeSMTP) *Mailer {
	t.Helper()
	host, port := hostPort(t, s.addr)
	return New(Config{
		Enabled:     true,
		Host:        host,
		Port:        port,
		From:        "kestrel@example.test",
		To:          []string{"soc@example.test"},
		MinSeverity: "high",
		Security:    "none",
		Timeout:     5 * time.Second,
	}, zap.NewNop())
}

func finding(severity string) *database.Vulnerability {
	return &database.Vulnerability{
		ID:             "vuln-1",
		Title:          "SQL injection in product search",
		Description:    "The q parameter is concatenated into a query.",
		Severity:       severity,
		Type:           "SQL Injection",
		Target:         "https://shop.example.test/search?q=",
		Impact:         "An attacker can read other rows.",
		Recommendation: "Use parameterized queries.",
		CreatedAt:      time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC),
	}
}

func TestNotifyVulnerabilityDeliversMessage(t *testing.T) {
	s := startFakeSMTP(t)
	m := testMailer(t, s)
	m.NotifyVulnerability(finding("high"))

	select {
	case body := <-s.messages:
		if !strings.Contains(body, "Subject: [Kestrel] HIGH finding: SQL injection in product search") {
			t.Fatalf("subject missing or corrupted:\n%s", body)
		}
		for _, want := range []string{
			"To: soc@example.test",
			"Content-Type: text/plain; charset=utf-8",
			"Severity: HIGH",
			"Target:   https://shop.example.test/search?q=",
			"Impact:",
			"Recommendation:",
			"notification, not a proof of exploitability",
		} {
			if !strings.Contains(body, want) {
				t.Fatalf("message missing %q:\n%s", want, body)
			}
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no message was delivered")
	}

	select {
	case env := <-s.envelopes:
		if !strings.Contains(env, "MAIL FROM:<kestrel@example.test>") {
			t.Fatalf("unexpected envelope:\n%s", env)
		}
		if !strings.Contains(env, "RCPT TO:<soc@example.test>") {
			t.Fatalf("unexpected envelope:\n%s", env)
		}
	case <-time.After(time.Second):
		t.Fatal("no envelope was recorded")
	}
}

func TestNotifyVulnerabilitySkipsBelowThreshold(t *testing.T) {
	s := startFakeSMTP(t)
	m := testMailer(t, s)
	m.NotifyVulnerability(finding("medium"))

	select {
	case body := <-s.messages:
		t.Fatalf("a below-threshold finding was emailed:\n%s", body)
	case <-time.After(300 * time.Millisecond):
	}
}

func TestSendRefusesHeaderInjection(t *testing.T) {
	s := startFakeSMTP(t)
	m := testMailer(t, s)
	m.cfg.To = []string{"soc@example.test\r\nBcc: attacker@example.test"}
	if err := m.Send(context.Background(), "subject", "body"); err == nil {
		t.Fatal("a recipient containing a line break was accepted")
	}
	select {
	case body := <-s.messages:
		t.Fatalf("an injected message was sent:\n%s", body)
	default:
	}
}

func TestSendRefusesStartTLSWhenServerDoesNotOfferIt(t *testing.T) {
	s := startFakeSMTP(t)
	m := testMailer(t, s)
	m.cfg.Security = "starttls"
	err := m.Send(context.Background(), "subject", "body")
	if err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Fatalf("expected a STARTTLS refusal, got %v", err)
	}
}

func TestNewDisablesIncompleteChannel(t *testing.T) {
	for name, cfg := range map[string]Config{
		"no host":       {Enabled: true, From: "a@b.test", To: []string{"c@d.test"}},
		"no recipients": {Enabled: true, Host: "mail.test", From: "a@b.test"},
		"no sender":     {Enabled: true, Host: "mail.test", To: []string{"c@d.test"}},
	} {
		if m := New(cfg, zap.NewNop()); m.Enabled() {
			t.Fatalf("%s: channel reported enabled", name)
		}
	}
}

func TestNewRefusesPlaintextCredentials(t *testing.T) {
	m := New(Config{
		Enabled:  true,
		Host:     "mail.example.test",
		Port:     25,
		Username: "kestrel",
		Password: "secret",
		From:     "a@b.test",
		To:       []string{"c@d.test"},
		Security: "none",
	}, zap.NewNop())
	if m.Enabled() {
		t.Fatal("a channel that would send a password in the clear was enabled")
	}
}

func TestMessageSubjectIsEncodedForNonASCII(t *testing.T) {
	v := finding("high")
	v.Title = "SQL 注入 in search"
	subject, _ := Message(v)
	if !strings.Contains(subject, "=?utf-8?") {
		// Message returns the raw subject; encoding happens in render. Send it
		// through the same helper to assert what lands in the header.
		if encoded := encodeSubject(subject); !strings.Contains(encoded, "=?utf-8?") {
			t.Fatalf("non-ASCII subject was not encoded: %q", encoded)
		}
	}
}

func TestVulnerabilityMessageIncludesProject(t *testing.T) {
	v := finding("critical")
	v.ProjectID = "proj-42"
	_, body := Message(v)
	if !strings.Contains(body, "Project:  proj-42") {
		t.Fatalf("project missing from body:\n%s", body)
	}
}
