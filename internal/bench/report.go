package bench

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// MarshalReport renders a report as tracked, byte-stable JSON: indented and
// newline-terminated, so a committed baseline and a fresh run can be compared
// for equality rather than merely for similar figures.
func MarshalReport(rep Report) ([]byte, error) {
	data, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// ParseReport decodes a tracked report, refusing a schema it does not
// understand so a stale baseline is a clear error and not a silent mismatch.
func ParseReport(data []byte) (Report, error) {
	var rep Report
	if err := json.Unmarshal(data, &rep); err != nil {
		return Report{}, err
	}
	if rep.Schema != Schema {
		return Report{}, fmt.Errorf("unexpected benchmark report schema %q (want %q)", rep.Schema, Schema)
	}
	return rep, nil
}

// WriteJSON writes a report to w as tracked JSON.
func WriteJSON(w io.Writer, rep Report) error {
	data, err := MarshalReport(rep)
	if err != nil {
		return err
	}
	_, err = w.Write(data)
	return err
}

// WriteText renders a run as a human-readable report. It states plainly what the
// numbers mean and what they do not: this measures how faithfully Kestrel's
// deterministic stages handle input whose ground truth is already known, not
// whether Kestrel can find a vulnerability on a live target.
func WriteText(w io.Writer, rep Report) {
	rule := strings.Repeat("=", 78)
	fmt.Fprintln(w, rule)
	fmt.Fprintln(w, "  KESTREL CAPABILITY BENCHMARK")
	fmt.Fprintln(w, "  Deterministic stages over a fixed in-repo corpus with known ground truth.")
	fmt.Fprintln(w, "  Measures ingestion/grouping fidelity, NOT vulnerability-detection capability.")
	fmt.Fprintln(w, rule)
	fmt.Fprintf(w, "  %-10s %-6s %8s %9s %9s %7s\n", "CORPUS", "CASES", "TP", "PRECISION", "RECALL", "F1")
	fmt.Fprintln(w, "  "+strings.Repeat("-", 74))
	for _, c := range rep.Corpora {
		fmt.Fprintf(w, "  %-10s %-6d %8d %9.4f %9.4f %7.4f\n",
			c.Corpus, c.Cases, c.Metrics.TP, c.Metrics.Precision, c.Metrics.Recall, c.Metrics.F1)
	}
	fmt.Fprintln(w, "  "+strings.Repeat("-", 74))
	fmt.Fprintf(w, "  %-10s %-6s %8d %9.4f %9.4f %7.4f\n",
		"overall", "", rep.Overall.TP, rep.Overall.Precision, rep.Overall.Recall, rep.Overall.F1)
	fmt.Fprintln(w, rule)

	for _, c := range rep.Corpora {
		fmt.Fprintf(w, "  %s (v%s): %s\n", c.Corpus, c.Version, c.Description)
		for _, r := range c.Results {
			status := "ok"
			switch {
			case r.Error != "":
				status = "STAGE ERROR"
			case len(r.Missing) > 0 || len(r.Spurious) > 0:
				status = "MISS"
			}
			fmt.Fprintf(w, "    [%-11s] %-14s missed=%d spurious=%d\n", status, r.ID, len(r.Missing), len(r.Spurious))
			for _, m := range r.Missing {
				fmt.Fprintf(w, "        - missed:   %s\n", m)
			}
			for _, s := range r.Spurious {
				fmt.Fprintf(w, "        - spurious: %s\n", s)
			}
			if r.Error != "" {
				fmt.Fprintf(w, "        - error:    %s\n", r.Error)
			}
		}
	}
	fmt.Fprintln(w, rule)
}

// MarkdownTable renders the aggregate figures as a Markdown table for the
// tracked results file.
func (rep Report) MarkdownTable() string {
	var b strings.Builder
	b.WriteString("| Corpus | Version | Cases | TP | FP | FN | Precision | Recall | F1 |\n")
	b.WriteString("| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |\n")
	for _, c := range rep.Corpora {
		fmt.Fprintf(&b, "| `%s` | %s | %d | %d | %d | %d | %.4f | %.4f | %.4f |\n",
			c.Corpus, c.Version, c.Cases, c.Metrics.TP, c.Metrics.FP, c.Metrics.FN,
			c.Metrics.Precision, c.Metrics.Recall, c.Metrics.F1)
	}
	fmt.Fprintf(&b, "| **overall** | | | %d | %d | %d | **%.4f** | **%.4f** | **%.4f** |\n",
		rep.Overall.TP, rep.Overall.FP, rep.Overall.FN,
		rep.Overall.Precision, rep.Overall.Recall, rep.Overall.F1)
	return b.String()
}
