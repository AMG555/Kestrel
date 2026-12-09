package multiagent

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	einoopenai "github.com/cloudwego/eino-ext/components/model/openai"
)

// Provider-failure classification.
//
// "Retryable" and "out of quota" look identical to a naive check — both usually
// arrive as HTTP 429 — but they demand opposite responses. A rate limit should
// back off and retry; an exhausted quota or an invalid key must fail fast, with
// a message that says what to fix, because retrying only burns attempts against
// a wall (and, for quota, may keep billing attempts). This file turns the raw
// provider error into a small closed vocabulary, keeps a bounded, in-memory
// record of recent failures for diagnostics, and arms a short "quota pause" so a
// burst of conversations does not hammer a provider that is already refusing.

// providerFailureKind is a closed vocabulary of provider-failure classes.
type providerFailureKind string

const (
	// providerFailureQuota: the account is out of quota/credit or billing is
	// blocked. Not retryable; a human must top up or fix billing.
	providerFailureQuota providerFailureKind = "quota_exhausted"
	// providerFailureAuth: the credential is missing, invalid or forbidden.
	providerFailureAuth providerFailureKind = "auth"
	// providerFailureRateLimit: a transient rate limit. Retryable.
	providerFailureRateLimit providerFailureKind = "rate_limit"
	// providerFailureUpstream: the provider returned a 5xx / busy signal. Retryable.
	providerFailureUpstream providerFailureKind = "upstream"
	// providerFailureNetwork: transport-level failure (dial/reset/timeout). Retryable.
	providerFailureNetwork providerFailureKind = "network"
	// providerFailureStream: the response stream broke mid-flight. Retryable.
	providerFailureStream providerFailureKind = "stream"
	// providerFailureTimeout: the caller's own deadline elapsed.
	providerFailureTimeout providerFailureKind = "timeout"
	// providerFailureCancelled: the caller cancelled.
	providerFailureCancelled providerFailureKind = "cancelled"
	// providerFailureUnknown: unclassified.
	providerFailureUnknown providerFailureKind = "unknown"
)

// quotaMarkers identify an out-of-quota / billing-blocked response. These must
// win over the generic 429 classification because providers commonly return a
// rate-limit status code for a terminal credit problem.
var quotaMarkers = []string{
	"insufficient_quota",
	"insufficient quota",
	"exceeded your current quota",
	"exceeded the current quota",
	"quota exceeded",
	"quota_exceeded",
	"out of quota",
	"not enough quota",
	"insufficient balance",
	"insufficient funds",
	"credit balance is too low",
	"you have no credits",
	"out of credits",
	"no credits remaining",
	"billing hard limit",
	"billing_not_active",
	"account is not active",
	"payment required",
	"payment_required",
}

var authMarkers = []string{
	"invalid api key",
	"incorrect api key",
	"invalid_api_key",
	"authentication",
	"unauthorized",
	"invalid authentication",
	"not authorized",
	"permission denied",
}

// IsProviderQuotaExhausted reports whether the error is a terminal
// out-of-quota/billing failure rather than a transient rate limit.
func IsProviderQuotaExhausted(err error) bool {
	kind, _, _ := ClassifyProviderFailure(err)
	return kind == providerFailureQuota
}

// ClassifyProviderFailure maps a provider/run error onto the closed vocabulary,
// returning the kind, the HTTP status (0 when not applicable) and a trimmed
// one-line summary suitable for logs and the UI.
func ClassifyProviderFailure(err error) (providerFailureKind, int, string) {
	if err == nil {
		return "", 0, ""
	}
	if errors.Is(err, context.Canceled) {
		return providerFailureCancelled, 0, einoTrimRetryErrorSummary(err.Error())
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return providerFailureTimeout, 0, einoTrimRetryErrorSummary(err.Error())
	}

	err = unwrapEinoRetryExhausted(err)
	lower := strings.ToLower(strings.TrimSpace(err.Error()))

	status := 0
	var apiErr *einoopenai.APIError
	if errors.As(err, &apiErr) && apiErr.HTTPStatusCode > 0 {
		status = apiErr.HTTPStatusCode
	}
	if status == 0 {
		status = httpStatusFromErrorText(lower)
	}

	summary := einoTrimRetryErrorSummary(err.Error())

	// Quota and auth are terminal: classify them before anything that keys off
	// the HTTP status (402 is unambiguous, but quota is often reported as 429).
	if status == 402 || containsAny(lower, quotaMarkers) {
		return providerFailureQuota, status, summary
	}
	if status == 401 || status == 403 || containsAny(lower, authMarkers) {
		return providerFailureAuth, status, summary
	}

	switch {
	case status == 429:
		return providerFailureRateLimit, status, summary
	case status == 408 || status == 409 || status == 425:
		return providerFailureRateLimit, status, summary
	case status >= 500 && status <= 599:
		return providerFailureUpstream, status, summary
	}

	// No parseable status: fall back to text markers.
	if containsAny(lower, []string{"too many requests", "rate limit", "rate_limit", "ratelimit"}) {
		return providerFailureRateLimit, status, summary
	}
	if containsAny(lower, []string{
		"connection reset", "connection refused", "connection closed",
		"i/o timeout", "no such host", "network is unreachable",
		"broken pipe", "read tcp", "write tcp", "dial tcp",
		"tls handshake timeout", "goaway", "unexpected eof",
	}) {
		return providerFailureNetwork, status, summary
	}
	if containsAny(lower, []string{
		"stream error", "failed to receive stream chunk", "unexpected end of json",
	}) {
		return providerFailureStream, status, summary
	}
	if containsAny(lower, []string{"overloaded", "capacity", "temporarily unavailable", "service unavailable"}) {
		return providerFailureUpstream, status, summary
	}
	return providerFailureUnknown, status, summary
}

func containsAny(haystack string, needles []string) bool {
	for _, n := range needles {
		if n != "" && strings.Contains(haystack, n) {
			return true
		}
	}
	return false
}

// ProviderFailureRecord is one observed provider failure, retained in the
// bounded log for diagnostics.
type ProviderFailureRecord struct {
	At      time.Time `json:"at"`
	Kind    string    `json:"kind"`
	Status  int       `json:"status,omitempty"`
	Summary string    `json:"summary"`
}

const providerFailureLogCapacity = 64

type providerFailureRing struct {
	mu    sync.Mutex
	buf   []ProviderFailureRecord
	next  int
	count int
}

func newProviderFailureRing(capacity int) *providerFailureRing {
	if capacity <= 0 {
		capacity = providerFailureLogCapacity
	}
	return &providerFailureRing{buf: make([]ProviderFailureRecord, capacity)}
}

func (r *providerFailureRing) add(rec ProviderFailureRecord) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.buf[r.next] = rec
	r.next = (r.next + 1) % len(r.buf)
	if r.count < len(r.buf) {
		r.count++
	}
}

// snapshot returns the records newest-first.
func (r *providerFailureRing) snapshot() []ProviderFailureRecord {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]ProviderFailureRecord, 0, r.count)
	for i := 0; i < r.count; i++ {
		idx := (r.next - 1 - i + len(r.buf)) % len(r.buf)
		out = append(out, r.buf[idx])
	}
	return out
}

var globalProviderFailureLog = newProviderFailureRing(providerFailureLogCapacity)

// providerQuotaPause arms a cooldown after a quota failure so subsequent runs
// fail fast with a clear message instead of retrying into the same wall.
type providerQuotaPause struct {
	mu    sync.Mutex
	until time.Time
}

// providerQuotaCooldown is the default pause window after a quota failure.
// A var (not const) so tests can shorten it.
var providerQuotaCooldown = 60 * time.Second

var globalProviderQuotaPause providerQuotaPause

func (p *providerQuotaPause) arm(d time.Duration) {
	if d <= 0 {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	until := time.Now().Add(d)
	if until.After(p.until) {
		p.until = until
	}
}

func (p *providerQuotaPause) remaining() time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.until.IsZero() {
		return 0
	}
	d := time.Until(p.until)
	if d < 0 {
		return 0
	}
	return d
}

// ProviderQuotaPauseRemaining reports how much of an active quota pause is left,
// or zero when no pause is armed.
func ProviderQuotaPauseRemaining() time.Duration {
	return globalProviderQuotaPause.remaining()
}

// RecordProviderFailure classifies err and appends it to the bounded log. A
// quota failure additionally arms the pause so later retries do not pile on.
func RecordProviderFailure(err error) {
	kind, status, summary := ClassifyProviderFailure(err)
	if kind == "" {
		return
	}
	globalProviderFailureLog.add(ProviderFailureRecord{
		At:      time.Now().UTC(),
		Kind:    string(kind),
		Status:  status,
		Summary: summary,
	})
	if kind == providerFailureQuota {
		globalProviderQuotaPause.arm(providerQuotaCooldown)
	}
}

// RecentProviderFailures returns up to the last providerFailureLogCapacity
// failures, newest first. It is safe for concurrent use.
func RecentProviderFailures() []ProviderFailureRecord {
	return globalProviderFailureLog.snapshot()
}

// ProviderFailureLogCapacity is the fixed bound of the in-memory failure log.
func ProviderFailureLogCapacity() int { return providerFailureLogCapacity }

// providerQuotaPauseError is returned when retries are skipped because a quota
// pause is active. It wraps the triggering error so diagnostics keep the cause.
func providerQuotaPauseError(remaining time.Duration, cause error) error {
	secs := int(remaining.Round(time.Second).Seconds())
	if secs < 1 {
		secs = 1
	}
	msg := fmt.Sprintf("provider quota exhausted; retries paused for %ds. Top up the account or fix billing, then resume.", secs)
	if cause != nil {
		return fmt.Errorf("%s (last error: %s)", msg, einoTrimRetryErrorSummary(cause.Error()))
	}
	return errors.New(msg)
}

// resetProviderQuotaPauseForTest clears the cooldown; test-only.
func resetProviderQuotaPauseForTest() {
	globalProviderQuotaPause.mu.Lock()
	globalProviderQuotaPause.until = time.Time{}
	globalProviderQuotaPause.mu.Unlock()
}
