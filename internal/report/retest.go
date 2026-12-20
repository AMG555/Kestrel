package report

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"kestrel/internal/database"
)

// RetestOutcome is the closed verdict vocabulary of an automated retest.
const (
	RetestOutcomeStillReproducible = "still_reproducible"
	RetestOutcomeFixed             = "fixed"
	RetestOutcomeCannotConfirm     = "cannot_confirm"
)

// RetestResult represents the execution outcome of automated vulnerability verification.
type RetestResult struct {
	VulnerabilityID string `json:"vulnerability_id"`
	Target          string `json:"target"`
	IsResolved      bool   `json:"is_resolved"`
	Status          string `json:"status"`  // legacy compatibility: "fixed" or "open"
	Outcome         string `json:"outcome"` // still_reproducible | fixed | cannot_confirm
	ExitCode        int    `json:"exit_code"`
	Output          string `json:"output"`
	Timestamp       string `json:"timestamp"`
	Message         string `json:"message"`
	// Operator context and the recorded lifecycle move. The handler fills
	// these after persisting the retest; the retest runner leaves them empty.
	Conditions    string `json:"conditions,omitempty"`
	FixedVersion  string `json:"fixed_version,omitempty"`
	StatusBefore  string `json:"status_before,omitempty"`
	StatusAfter   string `json:"status_after,omitempty"`
	StatusChanged bool   `json:"status_changed"`
	RetestID      string `json:"retest_id,omitempty"`
	// StatusNote explains why a status move was not applied (for example an
	// invalid lifecycle transition) instead of silently ignoring it.
	StatusNote string `json:"status_note,omitempty"`
}

// RunVulnerabilityRetest executes the PoC reproduction script against the target to verify if the vulnerability has been resolved.
func RunVulnerabilityRetest(ctx context.Context, v *database.Vulnerability, targetOverride string) (*RetestResult, error) {
	if v == nil {
		return nil, fmt.Errorf("vulnerability is nil")
	}

	pyScript, err := GeneratePoC(v, "python")
	if err != nil {
		return nil, fmt.Errorf("failed to generate verification script: %w", err)
	}

	cmdArgs := []string{"-c", pyScript}
	if strings.TrimSpace(targetOverride) != "" {
		cmdArgs = append(cmdArgs, "--target", strings.TrimSpace(targetOverride))
	}

	pyExec := "python3"
	if _, err := exec.LookPath("python3"); err != nil {
		if _, err2 := exec.LookPath("python"); err2 == nil {
			pyExec = "python"
		}
	}

	cmd := exec.CommandContext(ctx, pyExec, cmdArgs...)
	out, execErr := cmd.CombinedOutput()
	outputStr := string(out)

	exitCode := 0
	if execErr != nil {
		if exitErr, ok := execErr.(*exec.ExitError); ok {
			exitCode = exitErr.ExitCode()
		} else {
			// The script could not be started or was killed by the runtime.
			// That is not a verified fix; report it as inconclusive.
			exitCode = 2
		}
	}

	target := v.Target
	if trimmed := strings.TrimSpace(targetOverride); trimmed != "" {
		target = trimmed
	}
	nowStr := time.Now().UTC().Format(time.RFC3339)
	result := &RetestResult{
		VulnerabilityID: v.ID,
		Target:          target,
		ExitCode:        exitCode,
		Output:          outputStr,
		Timestamp:       nowStr,
	}

	// Exit code conventions from GeneratePoC:
	// Exit code 0: exploit indicator observed (still vulnerable)
	// Exit code 1: expected indicator absent (resolved / patched)
	// Exit code 2: connection failure or script error (cannot confirm)
	switch exitCode {
	case 1:
		result.IsResolved = true
		result.Status = "fixed"
		result.Outcome = RetestOutcomeFixed
		result.Message = "Vulnerability verified as FIXED: expected indicator was not triggered by target."
	case 0:
		result.IsResolved = false
		result.Status = "open"
		result.Outcome = RetestOutcomeStillReproducible
		result.Message = "Vulnerability STILL REPRODUCIBLE: target returned the exploit reproduction indicator."
	default:
		result.IsResolved = false
		result.Status = v.Status
		result.Outcome = RetestOutcomeCannotConfirm
		result.Message = fmt.Sprintf("Verification inconclusive (target connection failure or error code %d); status was not changed automatically.", exitCode)
	}

	return result, nil
}
