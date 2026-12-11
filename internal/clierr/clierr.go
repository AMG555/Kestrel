// Package clierr gives the Kestrel CLI a closed vocabulary of machine-readable
// error codes plus a JSON error renderer. Scripts and CI can branch on a stable
// `code` instead of parsing English prose, while humans keep the familiar text
// output.
package clierr

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// Code is a stable, machine-readable error classification. The set is a closed
// vocabulary so consumers can switch on it without version guesswork.
type Code string

const (
	// CodeUsage indicates bad command-line arguments or a missing subcommand.
	CodeUsage Code = "usage"
	// CodeConfig indicates the configuration could not be loaded or is invalid.
	CodeConfig Code = "config"
	// CodeDatabase indicates a datastore open/read/write failure.
	CodeDatabase Code = "database"
	// CodeNotFound indicates a requested entity does not exist.
	CodeNotFound Code = "not_found"
	// CodeExportFailed indicates a report/SARIF/SIEM export failed.
	CodeExportFailed Code = "export_failed"
	// CodeImportFailed indicates a scan import failed.
	CodeImportFailed Code = "import_failed"
	// CodeInitFailed indicates engagement initialization failed.
	CodeInitFailed Code = "init_failed"
	// CodeQualityGate indicates the SARIF quality gate found findings at or
	// above the configured threshold (exit code 2).
	CodeQualityGate Code = "quality_gate_failed"
	// CodeIncomplete indicates the assessment did not complete, so a
	// findings-free run must not be reported as clean (exit code 3).
	CodeIncomplete Code = "assessment_incomplete"
	// CodeAuditBroken indicates the hash-chained audit log failed verification.
	CodeAuditBroken Code = "audit_chain_broken"
	// CodeRetestVulnerable indicates a retest confirmed the target is still
	// vulnerable.
	CodeRetestVulnerable Code = "retest_vulnerable"
	// CodePreflightFailed indicates the validate-only preflight found a blocker
	// (bad config, unreachable or forbidden target) so the run must not start.
	CodePreflightFailed Code = "preflight_failed"
	// CodeIntegrityFailed indicates a publication's content-addressed integrity
	// could not be established: a divergent existing publication, or a manifest
	// whose recorded hashes no longer match the files on disk.
	CodeIntegrityFailed Code = "integrity_failed"
	// CodeAuthorizationInvalid indicates the engagement is not demonstrably
	// authorized for the work: no receipt, an expired or revoked one, a scope
	// that drifted, or a target the receipt does not cover (exit code 5).
	CodeAuthorizationInvalid Code = "authorization_invalid"
	// CodeAuthFailed indicates a login could not be performed, or a saved
	// session did not authenticate the check request. It is the outcome of the
	// `auth login` / `auth validate` commands.
	CodeAuthFailed Code = "auth_failed"
	// CodeStagingFailed indicates an operator-supplied file could not be staged
	// into the session workspace: an escape, a symlink, a denied credential
	// path, a size cap, or an existing destination.
	CodeStagingFailed Code = "staging_failed"
	// CodeBenchmarkRegression indicates a tracked benchmark metric fell below
	// its recorded baseline (exit code 2), the same shape as a quality gate.
	CodeBenchmarkRegression Code = "benchmark_regression"
	// CodeRuntime is the fallback for anything not otherwise classified.
	CodeRuntime Code = "runtime"
)

// Error carries a machine-readable Code with a human-readable message and
// optional structured Details.
type Error struct {
	Code    Code
	Message string
	Details map[string]any
	err     error
}

// New builds a coded error from a message.
func New(code Code, message string) *Error {
	return &Error{Code: code, Message: message}
}

// Wrap classifies an existing error under a code, preserving it for Unwrap.
func Wrap(code Code, err error) *Error {
	if err == nil {
		return nil
	}
	e := &Error{Code: code, Message: err.Error(), err: err}
	// Preserve structured details from an already-classified error so a caller
	// can attach context once and still have it reported after re-classifying.
	var inner *Error
	if errors.As(err, &inner) && len(inner.Details) > 0 {
		e.Details = inner.Details
	}
	return e
}

// WithDetails attaches structured context to an error.
func (e *Error) WithDetails(details map[string]any) *Error {
	if e == nil {
		return nil
	}
	e.Details = details
	return e
}

func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	return e.Message
}

// Unwrap exposes the wrapped error so errors.Is/As keep working.
func (e *Error) Unwrap() error { return e.err }

// CodeOf returns the error's code, defaulting to CodeRuntime.
func CodeOf(err error) Code {
	var ce *Error
	if errors.As(err, &ce) && ce.Code != "" {
		return ce.Code
	}
	return CodeRuntime
}

// DetailsOf returns the structured details attached to an error, if any.
func DetailsOf(err error) map[string]any {
	var ce *Error
	if errors.As(err, &ce) {
		return ce.Details
	}
	return nil
}

// Report writes err to w. In text mode it prints "<prefix>: <err>". In JSON mode
// it emits a single JSON object with a stable machine-readable code and the
// exit code the process is about to use. Output always ends with a newline.
func Report(w io.Writer, err error, exitCode int, prefix string, jsonMode bool) {
	if err == nil {
		return
	}
	if !jsonMode {
		if prefix != "" {
			fmt.Fprintf(w, "%s: %v\n", prefix, err)
		} else {
			fmt.Fprintln(w, err)
		}
		return
	}

	payload := map[string]any{
		"ok":    false,
		"error": errorObject(err, exitCode, prefix),
	}
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(payload)
}

func errorObject(err error, exitCode int, prefix string) map[string]any {
	obj := map[string]any{
		"code":      string(CodeOf(err)),
		"message":   err.Error(),
		"exit_code": exitCode,
	}
	if prefix != "" {
		obj["context"] = prefix
	}
	if details := DetailsOf(err); len(details) > 0 {
		obj["details"] = details
	}
	return obj
}
