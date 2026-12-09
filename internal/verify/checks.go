package verify

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// DifferentialCheck is the cheapest and strongest rung: it compares the response
// to an exploit payload against a benign control. A marker present only in the
// exploit response is a positive signal; a marker present in both means the
// signature is not specific to the exploit and the finding is refuted.
type DifferentialCheck struct {
	Prober Prober
}

func (d *DifferentialCheck) Name() string { return "differential" }
func (d *DifferentialCheck) Cost() int    { return 1 }

func (d *DifferentialCheck) Run(ctx context.Context, c Candidate) (Verdict, string, error) {
	if d.Prober == nil {
		return VerdictInconclusive, "no prober configured", nil
	}
	if strings.TrimSpace(c.SuccessSignature) == "" || strings.TrimSpace(c.ExploitPayload) == "" {
		return VerdictInconclusive, "missing success signature or exploit payload", nil
	}

	exploitResp, err := probeCandidate(ctx, d.Prober, c, c.ExploitPayload, "")
	if err != nil {
		return VerdictInconclusive, fmt.Sprintf("exploit probe failed: %v", err), err
	}
	benignResp, err := probeCandidate(ctx, d.Prober, c, c.BenignPayload, "")
	if err != nil {
		return VerdictInconclusive, fmt.Sprintf("benign control probe failed: %v", err), err
	}

	exploitHit := strings.Contains(exploitResp.Body, c.SuccessSignature)
	benignHit := strings.Contains(benignResp.Body, c.SuccessSignature)

	switch {
	case exploitHit && !benignHit:
		return VerdictVerified, fmt.Sprintf("marker %q present only in the exploit response (benign control clean)", c.SuccessSignature), nil
	case exploitHit && benignHit:
		return VerdictRefuted, fmt.Sprintf("marker %q appears in the benign control too; not specific to the exploit", c.SuccessSignature), nil
	default:
		return VerdictInconclusive, fmt.Sprintf("marker %q absent from both responses", c.SuccessSignature), nil
	}
}

// TimingCheck sends a payload that should introduce a measurable delay. A
// statistically clear delay is a positive signal; its absence is Inconclusive
// (jitter, caching and load make silence meaningless).
type TimingCheck struct {
	Prober Prober
}

func (t *TimingCheck) Name() string { return "timing" }
func (t *TimingCheck) Cost() int    { return 2 }

func (t *TimingCheck) Run(ctx context.Context, c Candidate) (Verdict, string, error) {
	if t.Prober == nil {
		return VerdictInconclusive, "no prober configured", nil
	}
	if strings.TrimSpace(c.DelayPayload) == "" || c.MinDelaySignal <= 0 {
		return VerdictInconclusive, "missing delay payload or signal threshold", nil
	}

	resp, err := probeCandidate(ctx, t.Prober, c, c.DelayPayload, "")
	if err != nil {
		return VerdictInconclusive, fmt.Sprintf("timing probe failed: %v", err), err
	}

	effective := resp.Duration
	if c.BaselineDelay > 0 {
		effective -= c.BaselineDelay
	}
	if effective >= c.MinDelaySignal {
		return VerdictVerified, fmt.Sprintf("observed delay %s exceeds threshold %s", effective.Round(time.Millisecond), c.MinDelaySignal), nil
	}
	return VerdictInconclusive, fmt.Sprintf("no delay signal (observed %s, threshold %s)", effective.Round(time.Millisecond), c.MinDelaySignal), nil
}

// CallbackSink records and reports out-of-band callbacks (for example an
// interactsh-style interaction server).
type CallbackSink interface {
	// Poll reports whether a callback for token has been observed.
	Poll(ctx context.Context, token string) (bool, error)
}

// OOBCheck sends a payload embedding an out-of-band callback URL and asks the
// sink whether the callback fired. A callback is definitive proof; no callback
// is Inconclusive (the target may be unreachable from the internet).
type OOBCheck struct {
	Prober  Prober
	Sink    CallbackSink
	Timeout time.Duration
}

func (o *OOBCheck) Name() string { return "oob" }
func (o *OOBCheck) Cost() int    { return 3 }

func (o *OOBCheck) Run(ctx context.Context, c Candidate) (Verdict, string, error) {
	if o.Prober == nil || o.Sink == nil {
		return VerdictInconclusive, "no prober or callback sink configured", nil
	}
	if strings.TrimSpace(c.OOBPayload) == "" || strings.TrimSpace(c.OOBToken) == "" {
		return VerdictInconclusive, "missing OOB payload or token", nil
	}

	if _, err := probeCandidate(ctx, o.Prober, c, c.OOBPayload, ""); err != nil {
		return VerdictInconclusive, fmt.Sprintf("OOB trigger probe failed: %v", err), err
	}

	deadline := time.NewTimer(o.Timeout)
	defer deadline.Stop()
	if o.Timeout <= 0 {
		deadline.Stop()
		deadline = time.NewTimer(5 * time.Second)
		defer deadline.Stop()
	}
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return VerdictInconclusive, "context cancelled before callback observed", ctx.Err()
		case <-deadline.C:
			return VerdictInconclusive, "no out-of-band callback observed within the window", nil
		case <-ticker.C:
			hit, err := o.Sink.Poll(ctx, c.OOBToken)
			if err != nil {
				return VerdictInconclusive, fmt.Sprintf("callback sink poll failed: %v", err), err
			}
			if hit {
				return VerdictVerified, "out-of-band callback received for the injected token", nil
			}
		}
	}
}
