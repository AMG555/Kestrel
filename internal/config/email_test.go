package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeEmailTestConfig(t *testing.T, dir, body string) string {
	t.Helper()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

func TestEmailDefaults(t *testing.T) {
	c := EmailConfig{}.WithDefaults()
	if c.Port != DefaultSMTPPort {
		t.Fatalf("port = %d, want %d", c.Port, DefaultSMTPPort)
	}
	if c.Security != "starttls" {
		t.Fatalf("security = %q, want starttls", c.Security)
	}
	if c.MinSeverity != "high" {
		t.Fatalf("min severity = %q, want high", c.MinSeverity)
	}
	if c.TimeoutSeconds != DefaultEmailTimeoutSecs {
		t.Fatalf("timeout = %d, want %d", c.TimeoutSeconds, DefaultEmailTimeoutSecs)
	}
	if c.Enabled {
		t.Fatal("defaults must not enable the channel")
	}
}

func TestEmailDefaultsDropBlankRecipients(t *testing.T) {
	c := EmailConfig{To: []string{" soc@example.test ", "", "  "}}.WithDefaults()
	if len(c.To) != 1 || c.To[0] != "soc@example.test" {
		t.Fatalf("recipients = %#v", c.To)
	}
}

func TestEmailValidate(t *testing.T) {
	valid := EmailConfig{
		Enabled:  true,
		Host:     "mail.example.test",
		Port:     587,
		From:     "kestrel@example.test",
		To:       []string{"soc@example.test"},
		Security: "starttls",
	}
	valid = valid.WithDefaults()
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}

	cases := map[string]struct {
		mutate func(*EmailConfig)
		want   string
	}{
		"no host":            {func(c *EmailConfig) { c.Host = "" }, "host is required"},
		"no sender":          {func(c *EmailConfig) { c.From = "" }, "from is required"},
		"no recipients":      {func(c *EmailConfig) { c.To = nil }, "at least one recipient"},
		"bad security":       {func(c *EmailConfig) { c.Security = "ssl" }, "not one of"},
		"bad severity":       {func(c *EmailConfig) { c.MinSeverity = "urgent" }, "min_severity"},
		"bad port":           {func(c *EmailConfig) { c.Port = 99999 }, "not a valid TCP port"},
		"line break in from": {func(c *EmailConfig) { c.From = "a@b.test\r\nBcc: c@d.test" }, "line break"},
		"plaintext creds":    {func(c *EmailConfig) { c.Security = "none"; c.Username = "kestrel"; c.Password = "x" }, "in the clear"},
		"not an address":     {func(c *EmailConfig) { c.To = []string{"soc"} }, "not an address"},
	}
	for name, tc := range cases {
		c := valid
		tc.mutate(&c)
		err := c.Validate()
		if err == nil {
			t.Fatalf("%s: accepted", name)
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: error %q does not mention %q", name, err, tc.want)
		}
	}
}

func TestEmailValidateAllowsPlaintextToLoopbackRelay(t *testing.T) {
	c := EmailConfig{
		Enabled:  true,
		Host:     "127.0.0.1",
		Port:     25,
		From:     "kestrel@example.test",
		To:       []string{"soc@example.test"},
		Username: "relay",
		Password: "x",
		Security: "none",
	}.WithDefaults()
	if err := c.Validate(); err != nil {
		t.Fatalf("loopback relay rejected: %v", err)
	}
}

func TestEmailDisabledSkipsValidation(t *testing.T) {
	// An operator may leave a draft `email:` block in the file; with the
	// channel off it must never fail start-up.
	c := EmailConfig{Enabled: false}.WithDefaults()
	if err := c.Validate(); err != nil {
		t.Fatalf("disabled config rejected: %v", err)
	}
}

func TestLoadEmailDefaultsAndPasswordFile(t *testing.T) {
	dir := t.TempDir()
	path := writeEmailTestConfig(t, dir, `
version: v0.0.0
email:
  enabled: true
  host: mail.example.test
  from: kestrel@example.test
  to: [soc@example.test]
  password_file: smtp.pass
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.Email.Port != DefaultSMTPPort || cfg.Email.Security != "starttls" {
		t.Fatalf("defaults not applied: %#v", cfg.Email)
	}
	if !strings.HasSuffix(cfg.Email.PasswordFile, "/smtp.pass") || strings.HasPrefix(cfg.Email.PasswordFile, "smtp") {
		t.Fatalf("password_file not resolved against the config dir: %q", cfg.Email.PasswordFile)
	}
}

func TestUnknownEmailKeyIsReported(t *testing.T) {
	dir := t.TempDir()
	path := writeEmailTestConfig(t, dir, `
version: v0.0.0
email:
  enabled: false
  smtp_host: mail.example.test
`)
	keys, err := UnknownKeys(path)
	if err != nil {
		t.Fatalf("unknown keys: %v", err)
	}
	found := false
	for _, k := range keys {
		if k == "email.smtp_host" {
			found = true
		}
	}
	if !found {
		t.Fatalf("typo email.smtp_host not reported: %v", keys)
	}
}
