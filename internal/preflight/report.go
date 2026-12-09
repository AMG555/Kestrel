package preflight

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// PrintReport writes a human-readable preflight report.
func PrintReport(w io.Writer, rep *Report) {
	if rep == nil {
		return
	}
	fmt.Fprintln(w, "Kestrel preflight (validate-only; no model calls, no probes)")

	icon := map[Status]string{StatusOK: "OK", StatusWarn: "WARN", StatusFail: "FAIL"}
	width := 0
	for _, c := range rep.Checks {
		if len(c.Name) > width {
			width = len(c.Name)
		}
	}
	for _, c := range rep.Checks {
		fmt.Fprintf(w, "  [%-4s] %-*s  %s\n", icon[c.Status], width, c.Name, c.Details)
		if c.Status != StatusOK && c.Remediation != "" {
			fmt.Fprintf(w, "           %-*s  -> %s\n", width, "", c.Remediation)
		}
	}

	switch {
	case !rep.OK:
		fmt.Fprintln(w, "Preflight failed: do not start the run.")
	case rep.HasWarnings:
		fmt.Fprintln(w, "Preflight passed with warnings.")
	default:
		fmt.Fprintln(w, "Preflight passed.")
	}
}

// PrintJSON writes the report as a single JSON object.
func PrintJSON(w io.Writer, rep *Report) {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	_ = enc.Encode(rep)
}

// Summary returns a one-line summary of the report, for logs.
func (r *Report) Summary() string {
	if r == nil {
		return "preflight: no report"
	}
	var fails, warns int
	for _, c := range r.Checks {
		switch c.Status {
		case StatusFail:
			fails++
		case StatusWarn:
			warns++
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "preflight: %d checks, %d targets, %d failed, %d warned", len(r.Checks), r.Targets, fails, warns)
	return b.String()
}
