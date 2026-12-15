package webhook

import (
	"context"
	"strings"
	"testing"
)

func TestCheckTargetRefusesUnsafeTargets(t *testing.T) {
	ctx := context.Background()
	bad := []struct{ name, url string }{
		{"loopback v4", "http://127.0.0.1:9000/hook"},
		{"loopback v6", "http://[::1]:9000/hook"},
		{"cloud metadata", "http://169.254.169.254/latest/meta-data/"},
		{"private 10/8", "http://10.0.0.5/hook"},
		{"private 192.168/16", "http://192.168.1.9/hook"},
		{"private 172.16/12", "http://172.16.4.4/hook"},
		{"unspecified", "http://0.0.0.0/hook"},
		{"bad scheme", "ftp://example.com/hook"},
		{"file scheme", "file:///etc/passwd"},
		{"embedded credentials", "http://user:pass@8.8.8.8/hook"},
		{"no host", "http:///hook"},
		{"empty", ""},
	}
	for _, c := range bad {
		if _, err := CheckTarget(ctx, c.url, false); err == nil {
			t.Errorf("%s: CheckTarget(%q) allowed an unsafe target", c.name, c.url)
		}
	}
}

func TestCheckTargetAllowsPublicAndOptIn(t *testing.T) {
	ctx := context.Background()
	// A public literal address needs no DNS resolution.
	if _, err := CheckTarget(ctx, "https://8.8.8.8/hook", false); err != nil {
		t.Fatalf("a public address was refused: %v", err)
	}
	// A private target is allowed only with the explicit opt-in.
	if _, err := CheckTarget(ctx, "http://127.0.0.1:9000/hook", true); err != nil {
		t.Fatalf("allowPrivate did not permit loopback: %v", err)
	}
	// The opt-in waives the address check only, never the scheme or the
	// credentials rule.
	if _, err := CheckTarget(ctx, "ftp://127.0.0.1/hook", true); err == nil {
		t.Fatal("allowPrivate waived the scheme check")
	}
	if _, err := CheckTarget(ctx, "http://u:p@127.0.0.1/hook", true); err == nil {
		t.Fatal("allowPrivate waived the credentials check")
	}
}

func TestMaskURLRedactsSecrets(t *testing.T) {
	got := MaskURL("https://user:s3cret@hooks.example.com/alert?token=abc123&channel=ops")
	if strings.Contains(got, "s3cret") || strings.Contains(got, "abc123") {
		t.Fatalf("MaskURL leaked a secret: %s", got)
	}
	if !strings.Contains(got, "hooks.example.com") {
		t.Fatalf("MaskURL dropped the host: %s", got)
	}
	if MaskURL("") != "" {
		t.Fatal("MaskURL of an empty string should be empty")
	}
}
