package webhook

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"kestrel/internal/database"
)

// Options configures one outbound webhook channel.
type Options struct {
	// URL is the endpoint. An empty URL disables the channel.
	URL string
	// MinSeverity is the minimum finding severity for a vulnerability event.
	MinSeverity string
	// Secret, when set, signs every delivery with an HMAC-SHA256 header so a
	// receiver can verify authenticity.
	Secret string
	// Events subscribes the channel to a subset of the event vocabulary. A nil
	// or empty set delivers every event.
	Events map[EventType]bool
	// Timeout bounds one delivery. Zero defaults to 8s.
	Timeout time.Duration
	// AllowPrivate permits loopback/private/link-local endpoints (a local lab).
	AllowPrivate bool
}

// Dispatcher delivers events to one operator-configured webhook endpoint.
//
// Every delivery re-checks the endpoint (scheme, credentials, resolved
// addresses) and refuses to follow redirects, so a delivery can never be
// steered at an address the guard did not approve. With a secret set, the exact
// bytes POSTed are signed, so a receiver can verify them independently.
type Dispatcher struct {
	opts   Options
	client *http.Client
}

// NewDispatcher builds a channel from options. A blank URL yields a disabled
// dispatcher that drops every event (Enabled reports false).
func NewDispatcher(opts Options) *Dispatcher {
	if opts.Timeout <= 0 {
		opts.Timeout = 8 * time.Second
	}
	client := &http.Client{
		Timeout: opts.Timeout,
		// Redirects are not followed: a webhook that answers 3xx could otherwise
		// point the delivery at an address CheckTarget never saw.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return &Dispatcher{opts: opts, client: client}
}

// Enabled reports whether the channel will deliver anything.
func (d *Dispatcher) Enabled() bool {
	return d != nil && strings.TrimSpace(d.opts.URL) != ""
}

// Signed reports whether deliveries carry a signature.
func (d *Dispatcher) Signed() bool {
	return d != nil && d.opts.Secret != ""
}

// MaskedURL names the endpoint safely for a log line or an error.
func (d *Dispatcher) MaskedURL() string {
	if d == nil {
		return ""
	}
	return MaskURL(d.opts.URL)
}

// Wants reports whether the channel subscribes to the given event type.
func (d *Dispatcher) Wants(t EventType) bool {
	if !d.Enabled() {
		return false
	}
	if len(d.opts.Events) == 0 {
		return true
	}
	return d.opts.Events[t]
}

// Deliver sends one event, checking the target and filtering by event type
// first. It returns nil when the channel is disabled or does not subscribe to
// the event, so a caller can always call Deliver without pre-checking.
func (d *Dispatcher) Deliver(ctx context.Context, evt Event) error {
	if !d.Wants(evt.Event) {
		return nil
	}
	if _, err := CheckTarget(ctx, d.opts.URL, d.opts.AllowPrivate); err != nil {
		return err
	}
	body, err := d.encode(evt)
	if err != nil {
		return fmt.Errorf("marshal webhook payload: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.opts.URL, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build webhook request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Kestrel-Webhook/1.0")
	if sig := Sign(d.opts.Secret, body); sig != "" {
		req.Header.Set(SignatureHeader, sig)
	}

	resp, err := d.client.Do(req)
	if err != nil {
		return fmt.Errorf("webhook dispatch to %s failed: %w", d.MaskedURL(), err)
	}
	defer resp.Body.Close()
	// Drain a bounded amount so the connection can be reused; never buffer an
	// unbounded response from the endpoint.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webhook %s responded with non-2xx status: %d", d.MaskedURL(), resp.StatusCode)
	}
	return nil
}

// DeliverAsync delivers in a background goroutine with a bounded context, so a
// slow endpoint never blocks the run or the request that produced the event.
func (d *Dispatcher) DeliverAsync(evt Event) {
	if !d.Wants(evt.Event) {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), d.opts.Timeout+2*time.Second)
		defer cancel()
		_ = d.Deliver(ctx, evt)
	}()
}

// VulnerabilityEvent builds a vulnerability.detected event for a finding. It
// reports false when the finding is below the channel's minimum severity, so a
// caller can decide synchronously whether anything will be sent.
func (d *Dispatcher) VulnerabilityEvent(v *database.Vulnerability) (Event, bool) {
	if v == nil || !ShouldAlert(v.Severity, d.opts.MinSeverity) {
		return Event{}, false
	}
	return Event{
		Event:     EventVulnerabilityDetected,
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Vulnerability: &VulnerabilitySummary{
			ID:          v.ID,
			Title:       v.Title,
			Severity:    v.Severity,
			Type:        v.Type,
			Target:      v.Target,
			Impact:      v.Impact,
			Remediation: v.Recommendation,
		},
	}, true
}

// NotifyVulnerability delivers a vulnerability.detected event for a finding, or
// does nothing when the finding is below the minimum severity.
func (d *Dispatcher) NotifyVulnerability(v *database.Vulnerability) {
	if !d.Enabled() {
		return
	}
	evt, ok := d.VulnerabilityEvent(v)
	if !ok {
		return
	}
	d.DeliverAsync(evt)
}

// encode renders the event body. A vulnerability event aimed at a Slack or
// Discord incoming webhook is rendered in the shape those receivers expect
// ({"text": ...}); every other event is the generic JSON payload. Whatever is
// rendered is what gets signed.
func (d *Dispatcher) encode(evt Event) ([]byte, error) {
	lower := strings.ToLower(d.opts.URL)
	if evt.Vulnerability != nil && (strings.Contains(lower, "hooks.slack.com") || strings.Contains(lower, "discord.com/api/webhooks")) {
		v := evt.Vulnerability
		text := fmt.Sprintf("🚨 *[Kestrel Alert]* %s Vulnerability Found: *%s*\n• *Target:* `%s`\n• *Type:* `%s`\n• *Severity:* `%s`",
			strings.ToUpper(v.Severity), v.Title, v.Target, v.Type, strings.ToUpper(v.Severity))
		return json.Marshal(map[string]interface{}{"text": text})
	}
	return json.Marshal(evt)
}
