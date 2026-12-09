package multiagent

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestClassifyProviderFailure(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want providerFailureKind
	}{
		{"nil", nil, ""},
		{"quota_body", errors.New(`status 429, body: {"error":{"message":"You exceeded your current quota","code":"insufficient_quota"}}`), providerFailureQuota},
		{"quota_billing", errors.New("HTTP 403: billing_not_active - payment required"), providerFailureQuota},
		{"payment_required_402", errors.New("http status: 402"), providerFailureQuota},
		{"rate_limit_429", errors.New("429 Too Many Requests: rate limit reached"), providerFailureRateLimit},
		{"auth_key", errors.New("401 Unauthorized: Incorrect API key provided"), providerFailureAuth},
		{"network", errors.New("dial tcp 1.2.3.4:443: connection refused"), providerFailureNetwork},
		{"stream", errors.New("stream error: failed to receive stream chunk"), providerFailureStream},
		{"upstream_503", errors.New("503 Service Unavailable"), providerFailureUpstream},
		{"cancelled", context.Canceled, providerFailureCancelled},
		{"timeout", context.DeadlineExceeded, providerFailureTimeout},
		{"unknown", errors.New("something entirely unexpected"), providerFailureUnknown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			kind, _, _ := ClassifyProviderFailure(tc.err)
			if kind != tc.want {
				t.Fatalf("ClassifyProviderFailure(%v) = %q, want %q", tc.err, kind, tc.want)
			}
		})
	}
}

func TestIsProviderQuotaExhausted(t *testing.T) {
	if !IsProviderQuotaExhausted(errors.New("insufficient_quota")) {
		t.Fatal("insufficient_quota must be classified as quota exhaustion")
	}
	if IsProviderQuotaExhausted(errors.New("429 rate limit exceeded")) {
		t.Fatal("a plain rate limit must not be treated as quota exhaustion")
	}
}

func TestQuotaIsNotTransientButRateLimitIs(t *testing.T) {
	quota := errors.New(`429 {"code":"insufficient_quota","message":"you exceeded your current quota"}`)
	if isEinoTransientRunError(quota) {
		t.Fatal("quota exhaustion must fail fast, not be retried")
	}
	if !isEinoTransientRunError(errors.New("429 too many requests")) {
		t.Fatal("a rate limit must remain retryable")
	}
}

func TestTransientRunErrorUserDetailReportsQuotaKind(t *testing.T) {
	kind, summary := einoTransientRunErrorUserDetail(errors.New("insufficient_quota: quota exceeded"))
	if kind != string(providerFailureQuota) {
		t.Fatalf("kind = %q, want %q", kind, providerFailureQuota)
	}
	if strings.TrimSpace(summary) == "" {
		t.Fatal("expected a non-empty summary")
	}
}

func TestRecordProviderFailureRingIsBoundedNewestFirst(t *testing.T) {
	ring := newProviderFailureRing(3)
	for _, s := range []string{"first", "second", "third", "fourth"} {
		ring.add(ProviderFailureRecord{Kind: "unknown", Summary: s})
	}
	got := ring.snapshot()
	if len(got) != 3 {
		t.Fatalf("ring should hold 3, got %d", len(got))
	}
	if got[0].Summary != "fourth" || got[2].Summary != "second" {
		t.Fatalf("ring not newest-first or dropped wrong entry: %+v", got)
	}
}

func TestRecordProviderFailureArmsQuotaPause(t *testing.T) {
	prevCooldown := providerQuotaCooldown
	providerQuotaCooldown = time.Minute
	t.Cleanup(func() {
		providerQuotaCooldown = prevCooldown
		resetProviderQuotaPauseForTest()
	})
	resetProviderQuotaPauseForTest()

	RecordProviderFailure(errors.New("insufficient_quota"))
	if remaining := ProviderQuotaPauseRemaining(); remaining <= 0 {
		t.Fatal("a quota failure must arm the pause")
	}
	// A non-quota failure must not arm the pause.
	resetProviderQuotaPauseForTest()
	RecordProviderFailure(errors.New("connection reset by peer"))
	if remaining := ProviderQuotaPauseRemaining(); remaining != 0 {
		t.Fatalf("a network failure must not arm a quota pause, got %s", remaining)
	}
}

func TestQuotaPauseSkipsTransientRetry(t *testing.T) {
	prevCooldown := providerQuotaCooldown
	providerQuotaCooldown = time.Minute
	t.Cleanup(func() {
		providerQuotaCooldown = prevCooldown
		resetProviderQuotaPauseForTest()
	})
	resetProviderQuotaPauseForTest()
	RecordProviderFailure(errors.New("insufficient_quota"))

	h := newEinoTransientRunRetryHandler(einoTransientRunRetryHandlerConfig{
		Context:  context.Background(),
		OrchMode: "deep",
	})
	res := h.Prepare(errors.New("429 too many requests"), nil, 0)
	if !res.Handled || res.Restarted {
		t.Fatalf("expected a handled, non-restarted decision, got %+v", res)
	}
	if res.Fatal == nil || !strings.Contains(res.Fatal.Error(), "quota") {
		t.Fatalf("expected a quota-pause fatal error, got %v", res.Fatal)
	}
}

func TestRecentProviderFailuresReturnsCopy(t *testing.T) {
	resetProviderQuotaPauseForTest()
	RecordProviderFailure(errors.New("dial tcp: connection refused"))
	got := RecentProviderFailures()
	if len(got) == 0 {
		t.Fatal("expected the failure to be recorded")
	}
	got[0].Kind = "mutated"
	if again := RecentProviderFailures(); again[0].Kind == "mutated" {
		t.Fatal("RecentProviderFailures leaked internal state")
	}
}

func TestProviderFailureLogCapacityPositive(t *testing.T) {
	if ProviderFailureLogCapacity() <= 0 {
		t.Fatal("failure log capacity must be positive")
	}
}
