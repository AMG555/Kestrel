package mcp

import (
	"errors"
	"strings"
	"testing"
	"time"

	"kestrel/internal/config"

	"go.uber.org/zap"
)

func TestSanitizeExternalMCPErrorMessageRedactsExpandedSecrets(t *testing.T) {
	t.Setenv("KESTREL_SANITIZE_URL_TOKEN", "URLSECRETVALUE")
	t.Setenv("KESTREL_SANITIZE_ARG_TOKEN", "ARGSECRETVALUE")
	t.Setenv("KESTREL_SANITIZE_ENV_TOKEN", "ENVSECRETVALUE")
	t.Setenv("KESTREL_SANITIZE_HEADER_TOKEN", "HEADERSECRETVALUE")
	stored := config.ExternalMCPServerConfig{
		Type: "sse",
		URL:  "https://user:${KESTREL_SANITIZE_URL_TOKEN}@mcp.example.test/events?token=${KESTREL_SANITIZE_URL_TOKEN}#frag-${KESTREL_SANITIZE_URL_TOKEN}",
		Args: []string{"--token", "${KESTREL_SANITIZE_ARG_TOKEN}"},
		Env: map[string]string{
			"API_KEY": "${KESTREL_SANITIZE_ENV_TOKEN}",
		},
		Headers: map[string]string{
			"Authorization": "Bearer ${KESTREL_SANITIZE_HEADER_TOKEN}",
		},
	}
	message := `connection failed: Post "https://user:URLSECRETVALUE@mcp.example.test/events?token=URLSECRETVALUE#frag-URLSECRETVALUE": ` +
		`dial tcp: context deadline exceeded; args=ARGSECRETVALUE env=ENVSECRETVALUE header="Bearer HEADERSECRETVALUE"`

	sanitized := sanitizeExternalMCPErrorMessage(stored, message)
	for _, secret := range []string{"URLSECRETVALUE", "ARGSECRETVALUE", "ENVSECRETVALUE", "HEADERSECRETVALUE"} {
		if strings.Contains(sanitized, secret) {
			t.Fatalf("sanitized error leaked %s: %q", secret, sanitized)
		}
	}
	if !strings.Contains(sanitized, "mcp.example.test/events") {
		t.Fatalf("sanitized error lost endpoint host/path: %q", sanitized)
	}
	if !strings.Contains(sanitized, "dial tcp: context deadline exceeded") {
		t.Fatalf("sanitized error lost diagnostic context: %q", sanitized)
	}
}

func TestSanitizeExternalMCPErrorMessagePreservesPlainErrors(t *testing.T) {
	stored := config.ExternalMCPServerConfig{Type: "http", URL: "http://127.0.0.1:19999/mcp"}
	const message = "dial tcp 127.0.0.1:19999: connect: connection refused"
	if got := sanitizeExternalMCPErrorMessage(stored, message); got != message {
		t.Fatalf("plain error changed: got %q want %q", got, message)
	}
}

func TestFailedClientErrorDoesNotStoreExpandedURLSecret(t *testing.T) {
	const secret = "MANAGERURLSECRETVALUE"
	t.Setenv("KESTREL_MANAGER_ERROR_TOKEN", secret)
	manager := NewExternalMCPManager(zap.NewNop())
	t.Cleanup(manager.StopAll)
	if err := manager.AddOrUpdateConfig("secret-url", config.ExternalMCPServerConfig{
		Type:              "http",
		URL:               "http://127.0.0.1:1/mcp?token=${KESTREL_MANAGER_ERROR_TOKEN}",
		Timeout:           1,
		ExternalMCPEnable: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := manager.StartClient("secret-url"); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if got := manager.GetError("secret-url"); got != "" {
			if strings.Contains(got, secret) {
				t.Fatalf("stored error leaked expanded secret: %q", got)
			}
			if !strings.Contains(got, "127.0.0.1:1") {
				t.Fatalf("stored error lost endpoint context: %q", got)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timed out waiting for failed connection error")
}

func TestSanitizeExternalMCPErrorMessageHandlesNilAndEmpty(t *testing.T) {
	if got := sanitizeExternalMCPErrorMessage(config.ExternalMCPServerConfig{}, ""); got != "" {
		t.Fatalf("empty message = %q", got)
	}
	err := errors.New("boom")
	if got := sanitizeExternalMCPErrorMessage(config.ExternalMCPServerConfig{}, err.Error()); got != "boom" {
		t.Fatalf("plain short error = %q", got)
	}
}
