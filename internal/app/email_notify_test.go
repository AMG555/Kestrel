package app

import (
	"bufio"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"kestrel/internal/config"
	"kestrel/internal/database"

	"go.uber.org/zap"
)

// recordingSMTP accepts a delivery and reports the message body. It is the
// smallest server that lets net/smtp finish, so the test exercises the real
// mailer rather than a stub.
func recordingSMTP(t *testing.T) (string, int, <-chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	messages := make(chan string, 1)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				reader := bufio.NewReader(conn)
				write := func(s string) { _, _ = conn.Write([]byte(s + "\r\n")) }
				write("220 test")
				for {
					line, err := reader.ReadString('\n')
					if err != nil {
						return
					}
					upper := strings.ToUpper(strings.TrimRight(line, "\r\n"))
					switch {
					case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"):
						write("250-test")
						write("250 OK")
					case upper == "DATA":
						write("354 go ahead")
						var body strings.Builder
						for {
							dataLine, derr := reader.ReadString('\n')
							if derr != nil {
								return
							}
							if strings.TrimRight(dataLine, "\r\n") == "." {
								break
							}
							body.WriteString(dataLine)
						}
						write("250 OK")
						select {
						case messages <- body.String():
						default:
						}
					case upper == "QUIT":
						write("221 bye")
						return
					default:
						write("250 OK")
					}
				}
			}(conn)
		}
	}()
	host, portText, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("split: %v", err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatalf("port: %v", err)
	}
	return host, port, messages
}

func emailConfig(host string, port int) *config.Config {
	return &config.Config{Email: config.EmailConfig{
		Enabled:        true,
		Host:           host,
		Port:           port,
		From:           "kestrel@example.test",
		To:             []string{"soc@example.test"},
		MinSeverity:    "high",
		Security:       "none",
		TimeoutSeconds: 5,
	}}
}

func TestBuildEmailNotifierDeliversFinding(t *testing.T) {
	host, port, messages := recordingSMTP(t)
	notifier := BuildEmailNotifier(emailConfig(host, port), zap.NewNop())
	if !notifier.Enabled() {
		t.Fatal("notifier is disabled for a valid config")
	}
	notifier.NotifyVulnerability(&database.Vulnerability{
		ID:        "v1",
		Title:     "Reflected XSS in search",
		Severity:  "high",
		Target:    "https://shop.example.test/search",
		Type:      "Cross-site Scripting",
		CreatedAt: time.Now().UTC(),
	})

	select {
	case body := <-messages:
		if !strings.Contains(body, "Subject: [Kestrel] HIGH finding: Reflected XSS in search") {
			t.Fatalf("unexpected subject:\n%s", body)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no email was delivered")
	}
}

func TestBuildEmailNotifierReadsPasswordFile(t *testing.T) {
	host, port, _ := recordingSMTP(t)
	passwordPath := filepath.Join(t.TempDir(), "smtp.pass")
	if err := os.WriteFile(passwordPath, []byte("s3cret\n"), 0o600); err != nil {
		t.Fatalf("write password: %v", err)
	}
	cfg := emailConfig(host, port)
	cfg.Email.PasswordFile = passwordPath

	// A password with security: none to a loopback relay is allowed, so this
	// exercises the file read rather than validation.
	notifier := BuildEmailNotifier(cfg, zap.NewNop())
	if !notifier.Enabled() {
		t.Fatal("notifier disabled after reading the password file")
	}
}

func TestBuildEmailNotifierMissingPasswordFileDisables(t *testing.T) {
	host, port, _ := recordingSMTP(t)
	cfg := emailConfig(host, port)
	cfg.Email.PasswordFile = filepath.Join(t.TempDir(), "absent")
	if notifier := BuildEmailNotifier(cfg, zap.NewNop()); notifier.Enabled() {
		t.Fatal("channel enabled with an unreadable password file")
	}
}

func TestBuildEmailNotifierRejectsInvalidConfig(t *testing.T) {
	cfg := emailConfig("", 0)
	cfg.Email.From = ""
	if notifier := BuildEmailNotifier(cfg, zap.NewNop()); notifier.Enabled() {
		t.Fatal("channel enabled without a host")
	}
}

func TestBuildEmailNotifierRespectsSeverityThreshold(t *testing.T) {
	host, port, messages := recordingSMTP(t)
	notifier := BuildEmailNotifier(emailConfig(host, port), zap.NewNop())
	notifier.NotifyVulnerability(&database.Vulnerability{
		ID: "v2", Title: "Missing header", Severity: "low", CreatedAt: time.Now().UTC(),
	})
	select {
	case body := <-messages:
		t.Fatalf("below-threshold finding was delivered:\n%s", body)
	case <-time.After(300 * time.Millisecond):
	}
}

func TestBuildEmailNotifierDisabledByDefault(t *testing.T) {
	cfg := &config.Config{}
	if notifier := BuildEmailNotifier(cfg, zap.NewNop()); notifier.Enabled() {
		t.Fatal("email alerts are enabled by default")
	}
	if notifier := BuildEmailNotifier(nil, zap.NewNop()); notifier.Enabled() {
		t.Fatal("nil config enabled email alerts")
	}
}
