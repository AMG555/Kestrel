package verify

import (
	"context"
	"strings"
	"testing"
	"time"
)

type funcProber struct {
	fn func(ctx context.Context, req ProbeRequest) (ProbeResponse, error)
}

func (f funcProber) Do(ctx context.Context, req ProbeRequest) (ProbeResponse, error) {
	return f.fn(ctx, req)
}

type fixedSink struct {
	hit bool
	err error
}

func (s fixedSink) Poll(context.Context, string) (bool, error) { return s.hit, s.err }

func TestInjectPayload(t *testing.T) {
	got, err := injectPayload("https://t.example/x?q={PAYLOAD}", "1 or 1=1")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "1+or+1%3D1") && !strings.Contains(got, "1%20or%201%3D1") {
		t.Fatalf("placeholder not substituted: %q", got)
	}

	got, err = injectPayload("https://t.example/search", "abc")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "kestrel_probe=abc") {
		t.Fatalf("payload not appended as query param: %q", got)
	}
}

func TestDifferential_Verified(t *testing.T) {
	p := funcProber{fn: func(_ context.Context, req ProbeRequest) (ProbeResponse, error) {
		body := "nothing interesting"
		if strings.Contains(req.URL, "x=exploit") {
			body = "SQL syntax error near marker-XYZ"
		}
		return ProbeResponse{StatusCode: 200, Body: body}, nil
	}}
	check := &DifferentialCheck{Prober: p}
	v, ev, err := check.Run(context.Background(), Candidate{
		URL: "https://t.example/item?id=1&x={PAYLOAD}", ExploitPayload: "exploit",
		BenignPayload: "benign", SuccessSignature: "marker-XYZ",
	})
	if err != nil || v != VerdictVerified {
		t.Fatalf("v=%q ev=%q err=%v", v, ev, err)
	}
}

func TestDifferential_Refuted(t *testing.T) {
	p := funcProber{fn: func(context.Context, ProbeRequest) (ProbeResponse, error) {
		return ProbeResponse{StatusCode: 200, Body: "always marker-XYZ here"}, nil
	}}
	check := &DifferentialCheck{Prober: p}
	v, _, err := check.Run(context.Background(), Candidate{
		URL: "https://t.example/?x={PAYLOAD}", ExploitPayload: "exploit",
		BenignPayload: "benign", SuccessSignature: "marker-XYZ",
	})
	if err != nil || v != VerdictRefuted {
		t.Fatalf("expected refuted, got v=%q err=%v", v, err)
	}
}

func TestDifferential_InconclusiveWithoutInputs(t *testing.T) {
	check := &DifferentialCheck{Prober: funcProber{fn: func(context.Context, ProbeRequest) (ProbeResponse, error) {
		t.Fatal("prober must not be called when inputs are missing")
		return ProbeResponse{}, nil
	}}}
	v, _, _ := check.Run(context.Background(), Candidate{URL: "https://t.example/"})
	if v != VerdictInconclusive {
		t.Fatalf("expected inconclusive, got %q", v)
	}
}

func TestTiming(t *testing.T) {
	fast := &TimingCheck{Prober: funcProber{fn: func(context.Context, ProbeRequest) (ProbeResponse, error) {
		return ProbeResponse{Duration: 30 * time.Millisecond}, nil
	}}}
	v, _, _ := fast.Run(context.Background(), Candidate{URL: "https://t.example/?x={PAYLOAD}", DelayPayload: "sleep5", MinDelaySignal: 4 * time.Second})
	if v != VerdictInconclusive {
		t.Fatalf("expected inconclusive for fast response, got %q", v)
	}

	slow := &TimingCheck{Prober: funcProber{fn: func(context.Context, ProbeRequest) (ProbeResponse, error) {
		return ProbeResponse{Duration: 5 * time.Second}, nil
	}}}
	v, _, _ = slow.Run(context.Background(), Candidate{URL: "https://t.example/?x={PAYLOAD}", DelayPayload: "sleep5", MinDelaySignal: 4 * time.Second, BaselineDelay: 200 * time.Millisecond})
	if v != VerdictVerified {
		t.Fatalf("expected verified for slow response, got %q", v)
	}
}

func TestOOB(t *testing.T) {
	check := &OOBCheck{
		Prober: funcProber{fn: func(context.Context, ProbeRequest) (ProbeResponse, error) {
			return ProbeResponse{StatusCode: 200}, nil
		}},
		Sink:    fixedSink{hit: true},
		Timeout: 2 * time.Second,
	}
	v, _, err := check.Run(context.Background(), Candidate{URL: "https://t.example/?x={PAYLOAD}", OOBPayload: "http://cb.example/tok", OOBToken: "tok"})
	if err != nil || v != VerdictVerified {
		t.Fatalf("v=%q err=%v", v, err)
	}
}

func TestOracle_AsymmetricDefaultIsInconclusive(t *testing.T) {
	// No signal anywhere: the oracle must return Inconclusive, never Refuted.
	o := &Oracle{Checks: []Check{
		&DifferentialCheck{Prober: funcProber{fn: func(context.Context, ProbeRequest) (ProbeResponse, error) {
			return ProbeResponse{Body: "clean"}, nil
		}}},
		&TimingCheck{Prober: funcProber{fn: func(context.Context, ProbeRequest) (ProbeResponse, error) {
			return ProbeResponse{Duration: time.Millisecond}, nil
		}}},
	}}
	res := o.Verify(context.Background(), Candidate{
		ID: "v1", URL: "https://t.example/?x={PAYLOAD}",
		ExploitPayload: "e", BenignPayload: "b", SuccessSignature: "sig",
		DelayPayload: "d", MinDelaySignal: time.Second,
	})
	if res.Verdict != VerdictInconclusive {
		t.Fatalf("expected inconclusive, got %q (%s)", res.Verdict, res.Evidence)
	}
	if len(res.Steps) != 2 {
		t.Fatalf("expected both rungs to run, got %d", len(res.Steps))
	}
}

func TestOracle_StopsAtFirstDecisiveVerdict(t *testing.T) {
	timingCalled := false
	o := &Oracle{Checks: []Check{
		&DifferentialCheck{Prober: funcProber{fn: func(_ context.Context, req ProbeRequest) (ProbeResponse, error) {
			body := "clean"
			if strings.Contains(req.URL, "EXPLOITTOKEN") {
				body = "sig"
			}
			return ProbeResponse{Body: body}, nil
		}}},
		&TimingCheck{Prober: funcProber{fn: func(context.Context, ProbeRequest) (ProbeResponse, error) {
			timingCalled = true
			return ProbeResponse{StatusCode: 200}, nil
		}}},
	}}
	res := o.Verify(context.Background(), Candidate{
		URL: "https://t.example/?x={PAYLOAD}", ExploitPayload: "EXPLOITTOKEN", BenignPayload: "benign", SuccessSignature: "sig",
	})
	if res.Verdict != VerdictVerified {
		t.Fatalf("expected verified, got %q", res.Verdict)
	}
	if timingCalled {
		t.Fatal("ladder must stop after a decisive verdict")
	}
	if res.Method != "differential" {
		t.Fatalf("method = %q", res.Method)
	}
}
