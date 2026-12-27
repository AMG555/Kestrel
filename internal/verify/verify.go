// Package verify implements a non-LLM verification oracle: it turns a
// "possible" finding into a proven one using signals that live entirely outside
// any language model — differential response, timing, and out-of-band callbacks.
//
// The oracle is deliberately asymmetric. Only a positive, observed signal
// produces VerdictVerified. The mere absence of a signal is VerdictInconclusive,
// never VerdictRefuted, because silence can mean a blocked probe, a dead target,
// or a misconfigured injection just as easily as a patched endpoint.
package verify

import (
	"context"
	"strings"
	"time"
)

// Verdict is the closed three-way outcome of a verification run.
type Verdict string

const (
	// VerdictVerified means a positive, observed signal proved the finding.
	VerdictVerified Verdict = "verified"
	// VerdictInconclusive means no decisive signal was observed. This is the
	// default: silence never refutes.
	VerdictInconclusive Verdict = "inconclusive"
	// VerdictRefuted means a control proved the signal is not specific to the
	// exploit (for example a benign request shows the same marker).
	VerdictRefuted Verdict = "refuted"
)

// Result is the outcome of running the oracle ladder.
type Result struct {
	CandidateID string    `json:"candidate_id,omitempty"`
	Verdict     Verdict   `json:"verdict"`
	Method      string    `json:"method,omitempty"`
	Evidence    string    `json:"evidence,omitempty"`
	ObservedAt  time.Time `json:"observed_at"`
	// Steps records every check that ran, in order, for audit.
	Steps []Step `json:"steps,omitempty"`
}

// Verified reports whether the oracle reached a positive verdict.
func (r Result) Verified() bool { return r.Verdict == VerdictVerified }

// Step is the record of a single check in the ladder.
type Step struct {
	Check    string        `json:"check"`
	Verdict  Verdict       `json:"verdict"`
	Evidence string        `json:"evidence,omitempty"`
	Errored  bool          `json:"errored,omitempty"`
	Duration time.Duration `json:"duration"`
}

// Candidate describes one concrete thing to verify. Empty fields make the
// relevant checks return Inconclusive rather than guessing.
type Candidate struct {
	ID     string
	URL    string
	Method string
	Header map[string]string

	// Differential check inputs.
	BenignPayload  string
	ExploitPayload string
	// ExploitPayloads adds alternate exploit probe shapes sharing one success
	// signature (for example server-side template expression wrappers). The
	// differential check tries them in order after the benign control and stops
	// at the first hit.
	ExploitPayloads   []string
	SuccessSignature  string
	SuccessSignatures []string
	// RequireContentType requires the exploit response Content-Type to contain
	// this substring before a matching signature is accepted as verified.
	RequireContentType string

	// Timing check inputs.
	DelayPayload   string
	BaselineDelay  time.Duration // observed baseline, optional
	MinDelaySignal time.Duration // delay that counts as a positive signal

	// Out-of-band check inputs.
	OOBPayload string
	OOBToken   string
}

// Check is one rung of the verification ladder.
type Check interface {
	// Name identifies the check in audit output.
	Name() string
	// Cost orders the ladder; lower-cost checks run first.
	Cost() int
	// Run performs the check and returns a verdict (never an error verdict):
	// operational failures must be reported as VerdictInconclusive so the
	// ladder continues rather than refuting on infrastructure faults.
	Run(ctx context.Context, c Candidate) (Verdict, string, error)
}

// Oracle runs an ordered ladder of checks and returns the first decisive
// verdict. A decisive verdict is Verified or Refuted; Inconclusive rungs fall
// through to the next, more expensive rung.
type Oracle struct {
	Checks []Check
	// Clock allows deterministic timestamps in tests; defaults to time.Now.
	Clock func() time.Time
}

// DefaultOracle returns the standard cost-ordered ladder.
func DefaultOracle() *Oracle {
	return &Oracle{Checks: []Check{
		&DifferentialCheck{},
		&TimingCheck{},
		&OOBCheck{},
	}}
}

// Verify runs the ladder. It never returns an error: the verdict encodes the
// outcome and per-step failures are recorded as Inconclusive.
func (o *Oracle) Verify(ctx context.Context, c Candidate) Result {
	clock := o.Clock
	if clock == nil {
		clock = time.Now
	}
	checks := o.Checks
	if len(checks) == 0 {
		checks = DefaultOracle().Checks
	}

	res := Result{
		CandidateID: c.ID,
		Verdict:     VerdictInconclusive,
		ObservedAt:  clock().UTC(),
	}

	for _, chk := range checks {
		if ctx.Err() != nil {
			break
		}
		start := clock()
		verdict, evidence, err := chk.Run(ctx, c)
		step := Step{
			Check:    chk.Name(),
			Verdict:  verdict,
			Evidence: evidence,
			Errored:  err != nil,
			Duration: clock().Sub(start),
		}
		if err != nil && verdict == "" {
			step.Verdict = VerdictInconclusive
			verdict = VerdictInconclusive
		}
		res.Steps = append(res.Steps, step)

		if verdict == VerdictVerified || verdict == VerdictRefuted {
			res.Verdict = verdict
			res.Method = chk.Name()
			res.Evidence = evidence
			return res
		}
	}
	// No decisive signal: keep the most recent rung's explanation so callers
	// can say why the oracle stayed inconclusive rather than leaving a blank.
	if res.Evidence == "" {
		for i := len(res.Steps) - 1; i >= 0; i-- {
			if strings.TrimSpace(res.Steps[i].Evidence) != "" {
				res.Evidence = res.Steps[i].Evidence
				break
			}
		}
	}
	return res
}
