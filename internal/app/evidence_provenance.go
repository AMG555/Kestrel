package app

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strings"

	"kestrel/internal/database"
)

// minProvenanceFragment is the shortest evidence line worth checking. Below
// this, a line is usually a status word or a bare URL that any tool call for
// the target would satisfy, so matching it proves nothing.
const minProvenanceFragment = 24

// ansiEscape strips terminal color sequences from tool output, which some
// scanners emit and which would otherwise never match a clean evidence line.
var ansiEscape = regexp.MustCompile(`\x1b\[[0-9;]*[A-Za-z]`)

// httpStatusLine finds the status a quoted response reported, whether it was
// written as an HTTP start line, as prose ("HTTP 302 redirect") or as a bare
// "status: 403".
var httpStatusLine = regexp.MustCompile(`(?i)(?:HTTP(?:/\d(?:\.\d)?)?\s+|status(?:[ _]code)?["']?\s*[:=]\s*["']?)([1-5]\d\d)\b`)

// evidenceProvenance reports whether a recorded finding's evidence can be tied
// to output the agent actually received.
type evidenceProvenance struct {
	// Checked is false when the conversation has no tool executions to check
	// against (for example a finding recorded by hand through the API). A
	// record without tool output is allowed but cannot be called observed.
	Checked bool
	// Matched reports that at least one distinctive evidence line appears in a
	// tool execution from this conversation.
	Matched bool
	// ExecutionID names the execution the evidence matched, for the audit log.
	ExecutionID string
	// MatchedLine is the evidence line that matched, for diagnostics.
	MatchedLine string
	// SourceTool, SourceOutput and SourceLine describe the recorded execution
	// that satisfied the check: the tool that ran, the output it produced and
	// the raw output line that matched. They are what the receipt artifact is
	// built from, so the finding keeps the bytes rather than only a claim that
	// some bytes once matched.
	SourceTool   string
	SourceOutput string
	SourceLine   string
	// Reason explains a rejected record in terms the agent can act on.
	Reason string
}

// verifyEvidenceProvenance checks that a finding's evidence quotes bytes that
// appear in a tool execution from the same conversation. An autonomous agent
// has no other legitimate source for a header, status line or response body, so
// a claim that matches nothing is treated as unobserved and refused rather than
// stored as a real finding.
//
// The check is deliberately forgiving about structure and strict about
// content: evidence may add prose, numbering and formatting, but at least one
// distinctive line must appear verbatim (case- and whitespace-insensitive) in
// the recorded tool arguments, result, error or partial output.
func verifyEvidenceProvenance(db *database.DB, conversationID, target, evidence string) evidenceProvenance {
	evidence = strings.TrimSpace(evidence)
	if db == nil || strings.TrimSpace(conversationID) == "" || evidence == "" {
		return evidenceProvenance{}
	}

	executions, err := db.LoadRecentToolExecutionsForConversation(conversationID, 200)
	if err != nil || len(executions) == 0 {
		return evidenceProvenance{}
	}

	type source struct {
		id     string
		tool   string
		target string
		output string
		raw    string
	}
	sources := make([]source, 0, len(executions))
	for _, exec := range executions {
		if exec == nil {
			continue
		}
		var all, output strings.Builder
		all.WriteString(exec.ToolName)
		all.WriteString("\n")
		all.WriteString(exec.Status)
		all.WriteString("\n")
		if len(exec.Arguments) > 0 {
			if raw, err := json.Marshal(exec.Arguments); err == nil {
				all.WriteString(string(raw))
				all.WriteString("\n")
				if decoded, derr := url.QueryUnescape(string(raw)); derr == nil {
					all.WriteString(decoded)
					all.WriteString("\n")
				}
			}
		}
		if exec.Result != nil {
			for _, content := range exec.Result.Content {
				output.WriteString(content.Text)
				output.WriteString("\n")
			}
		}
		if exec.Error != "" {
			output.WriteString(exec.Error)
			output.WriteString("\n")
		}
		if exec.PartialOutput != "" {
			output.WriteString(exec.PartialOutput)
			output.WriteString("\n")
		}
		all.WriteString(output.String())
		sources = append(sources, source{
			id:     exec.ID,
			tool:   exec.ToolName,
			target: normalizeEvidence(all.String()),
			output: normalizeEvidence(output.String()),
			raw:    strings.TrimSuffix(output.String(), "\n"),
		})
	}

	// A finding whose target never appears in a tool call is a claim about a
	// host this session never touched; reject it even if some line matches.
	if host := targetHost(target); host != "" {
		touched := false
		for _, h := range sources {
			if strings.Contains(h.target, host) {
				touched = true
				break
			}
		}
		if !touched {
			return evidenceProvenance{
				Checked: true,
				Reason:  "evidence provenance check failed: this conversation has no tool call for target " + host + ". Run the request first, then record what you observed.",
			}
		}
	}

	for _, line := range evidenceLines(evidence) {
		normalized := normalizeEvidence(line)
		if len(normalized) < minProvenanceFragment {
			continue
		}
		// A line that is only the target URL adds nothing: every call for that
		// target contains it.
		if normalized == normalizeEvidence(target) || strings.HasPrefix(normalized, "http") && len(strings.Fields(normalized)) == 1 {
			continue
		}
		candidates := []string{normalized}
		for _, token := range strings.Fields(normalized) {
			if len(token) >= minProvenanceFragment {
				candidates = append(candidates, token)
			}
		}
		// Evidence must come from output the tool returned, not merely from a
		// request the agent sent: a URL or payload in the arguments proves the
		// call happened, not that the response contained what the finding says.
		for _, candidate := range candidates {
			for _, h := range sources {
				if strings.Contains(h.output, candidate) {
					return evidenceProvenance{
						Checked:      true,
						Matched:      true,
						ExecutionID:  h.id,
						MatchedLine:  strings.TrimSpace(line),
						SourceTool:   h.tool,
						SourceOutput: h.raw,
						SourceLine:   rawLineContaining(h.raw, candidate),
					}
				}
			}
		}
	}

	return evidenceProvenance{
		Checked: true,
		Reason: "evidence provenance check failed: none of the quoted evidence appears in this conversation's tool output. " +
			"Do not write headers, cookies, status lines or response bodies you did not observe. " +
			"Re-run the exact request now and paste a line from the actual tool output (a response header, status line, body fragment or command output), then record again.",
	}
}

// rawLineContaining recovers the output line that matched, as the tool printed
// it. The gate matches normalized text, but a receipt must quote the bytes the
// tool actually returned, not the agent's paraphrase, so the raw line is looked
// up in the original output.
func rawLineContaining(raw, normalized string) string {
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		if strings.Contains(normalizeEvidence(line), normalized) {
			return strings.TrimSpace(line)
		}
	}
	return ""
}

// evidenceLines splits evidence into candidate fragments, removing list
// markers so "3. server: ..." still matches the raw line.
func evidenceLines(evidence string) []string {
	raw := strings.Split(strings.ReplaceAll(evidence, "\r\n", "\n"), "\n")
	lines := make([]string, 0, len(raw))
	for _, line := range raw {
		line = strings.TrimSpace(line)
		line = strings.TrimLeft(line, "-*•> ")
		line = strings.TrimSpace(line)
		// Strip a leading "1. " / "2) " style marker.
		if i := strings.IndexAny(line, ".)"); i > 0 && i <= 3 {
			prefix := line[:i]
			if strings.Trim(prefix, "0123456789") == "" {
				line = strings.TrimSpace(line[i+1:])
			}
		}
		if line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

// normalizeEvidence lowercases, strips ANSI colors and collapses whitespace so
// formatting differences do not defeat a real match.
func normalizeEvidence(s string) string {
	s = ansiEscape.ReplaceAllString(s, "")
	s = strings.ToLower(s)
	return strings.Join(strings.Fields(s), " ")
}

// targetHost extracts a comparable host from a URL or bare host.
func targetHost(target string) string {
	target = strings.TrimSpace(target)
	if target == "" {
		return ""
	}
	if strings.Contains(target, "://") {
		if u, err := url.Parse(target); err == nil && u.Host != "" {
			return strings.ToLower(u.Host)
		}
	}
	fields := strings.Fields(target)
	if len(fields) == 0 {
		return ""
	}
	host := fields[0]
	if i := strings.IndexAny(host, "/?#"); i > 0 {
		host = host[:i]
	}
	return strings.ToLower(host)
}

// impactIsOnlyRejection reports whether a critical finding's impact evidence
// quotes HTTP status lines and every one of them is a refusal. A token whose
// signature validates but which the server answers with 403 is a good finding,
// but the response the agent is citing proves the guard worked, not that the
// guard was bypassed; the same is true of a 401. Text with no status line at
// all (command output, a browser snapshot, extracted data) is left alone.
func impactIsOnlyRejection(impact string) bool {
	statuses := httpStatusLine.FindAllStringSubmatch(impact, -1)
	if len(statuses) == 0 {
		return false
	}
	for _, match := range statuses {
		if match[1][0] != '4' && match[1][0] != '5' {
			return false
		}
	}
	return true
}

// impactIsOnlyRedirect reports whether a critical finding's impact evidence
// quotes HTTP status lines and every one of them is a redirect. A 302 to a
// protected page shows where the server points a client, not what the page
// returned to an unauthenticated client; quoting only the redirect as proof of
// impact (for example an authentication bypass that never loaded the console)
// overstates what was demonstrated. Evidence with a 2xx line, or no status line
// at all (command output, extracted data), is left to the normal gates.
func impactIsOnlyRedirect(impact string) bool {
	statuses := httpStatusLine.FindAllStringSubmatch(impact, -1)
	if len(statuses) == 0 {
		return false
	}
	for _, match := range statuses {
		if match[1][0] != '3' {
			return false
		}
	}
	return true
}
