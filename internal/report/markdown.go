package report

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"kestrel/internal/authorization"
	"kestrel/internal/database"
	"kestrel/internal/decay"
	"kestrel/internal/mcp"
	"kestrel/internal/modeltier"
	"kestrel/internal/runstate"
	"kestrel/internal/triage"
)

// MarkdownReportOptions contains data for generating a Markdown assessment report.
type MarkdownReportOptions struct {
	Project        *database.Project
	Vulns          []*database.Vulnerability
	ToolExecutions []*mcp.ToolExecution
	GeneratedAt    time.Time
	// Authorization, when set, renders the receipt that governs the engagement
	// and the verdict computed against the scope this report was rendered for.
	Authorization *AuthorizationEvidence
	// Assessment, when set, drives an explicit "incomplete vs clean" statement.
	Assessment *runstate.Assessment
	// Coverage, when set, is rendered as the coverage ledger section.
	Coverage *runstate.Coverage
	// Decisions, when set, is rendered as the structured decision-log appendix.
	Decisions []*database.DecisionLogEntry
	// TestObjects, when set, is rendered as the test-object registry section: what
	// the engagement created on the target, and whether it is known to be gone.
	TestObjects []*database.TestObject
	// Verdicts maps a vulnerability ID to its non-LLM verification verdict, so
	// the report can mark a finding VERIFIED (proven outside any model) rather
	// than leaving every finding as an unqualified "possible".
	Verdicts map[string]string
	// RedactPoC applies a "describe, don't embed" policy to the report: the
	// literal PoC-bearing fields (reproduction steps and verbatim evidence) are
	// replaced with a placeholder and a content digest so a shared report cannot
	// be replayed as an exploit. The finding is still reported in full.
	RedactPoC bool
	// Reliability, when enabled, annotates each inferential finding with a
	// machine-derived confidence cap based on the model that produced it. The
	// agent's own confidence is left intact. A zero-value policy annotates
	// nothing.
	Reliability modeltier.Policy
	// Relevance, when enabled, annotates each finding with an age-based freshness
	// signal (a half-life relevance score and a staleness flag). It never changes
	// severity and never removes a finding: an old finding is marked stale, not
	// hidden. A zero-value policy annotates nothing.
	Relevance decay.Policy
	// Now is the reference time for age-based annotations. Zero means
	// time.Now().UTC(), matching GeneratedAt.
	Now time.Time
	// Scoring attaches a cheap, deterministic, non-LLM triage label to each
	// finding: a false-positive likelihood, a relative priority and a closed
	// label (see internal/triage). A zero-value policy annotates nothing. A label
	// is a hint, never a suppression: the finding is always listed in full.
	Scoring triage.Policy
}

// AuthorizationEvidence pairs the governing authorization receipt with the
// verdict computed for the scope the artifact was rendered against. It is
// rendered into the report so a reader can see who authorized the work, over
// which scope, and whether that authorization was still in force.
type AuthorizationEvidence struct {
	Receipt *authorization.Receipt
	Verdict authorization.Verdict
}

// RenderMarkdownReport generates a structured, audit-ready Markdown pentest assessment report.
func RenderMarkdownReport(opts MarkdownReportOptions) string {
	projectName := "Target Assessment"
	if opts.Project != nil && strings.TrimSpace(opts.Project.Name) != "" {
		projectName = opts.Project.Name
	}

	genTime := opts.GeneratedAt
	if genTime.IsZero() {
		genTime = time.Now().UTC()
	}
	// Age-based annotations are relative to a single reference instant so every
	// finding in one report ages against the same clock.
	now := opts.Now
	if now.IsZero() {
		now = genTime
	}
	staleCount := 0
	if opts.Relevance.Annotates() {
		for _, v := range opts.Vulns {
			if opts.Relevance.IsStale(decay.Since(v.UpdatedAt, v.CreatedAt), now) {
				staleCount++
			}
		}
	}

	var critical, high, medium, low, info, unrated int
	for _, v := range opts.Vulns {
		switch strings.ToLower(strings.TrimSpace(v.Severity)) {
		case "critical":
			critical++
		case "high":
			high++
		case "medium":
			medium++
		case "low":
			low++
		case "info":
			info++
		default:
			// An unrecognized severity is never folded into "Informational":
			// that would launder an unrated finding into a rated one. It is
			// counted and named separately so the buckets still sum to the total.
			unrated++
		}
	}
	total := len(opts.Vulns)

	// Cheap, non-LLM triage labels (see internal/triage). Computed once so the
	// summary and the per-finding bodies agree.
	triageAssessments := map[string]triage.Assessment{}
	if opts.Scoring.EnabledEffective() {
		triageAssessments = buildTriageAssessments(opts, now)
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("# Security Assessment Report — %s\n\n", projectName))
	sb.WriteString(fmt.Sprintf("- **Generated:** %s\n", genTime.Format("2006-01-02 15:04:05 UTC")))
	sb.WriteString("- **Platform:** Kestrel Security Workbench (Self-Hosted)\n")
	if opts.Project != nil && opts.Project.ID != "" {
		sb.WriteString(fmt.Sprintf("- **Project ID:** `%s`\n", opts.Project.ID))
	}
	sb.WriteString("- **Verification:** SHA-256 Hash-Chained Audit Ledger & Verbatim Evidence\n\n")

	if a := opts.Authorization; a != nil && a.Receipt != nil {
		renderAuthorizationSection(&sb, a)
	}

	sb.WriteString("## Executive Summary\n\n")
	sb.WriteString(fmt.Sprintf("This security assessment report summarizes findings identified for **%s**. ", projectName))
	incomplete := opts.Assessment != nil && opts.Assessment.Incomplete()
	if total == 0 {
		if incomplete {
			sb.WriteString("**No findings were recorded, but this assessment did not fully complete** — see *Coverage & Assessment Completeness* below. An incomplete run must not be read as a clean one.\n\n")
		} else {
			sb.WriteString("No confirmed vulnerabilities were identified during this assessment cycle.\n\n")
		}
	} else {
		sb.WriteString(fmt.Sprintf("A total of **%d** vulnerabilities were identified (%d Critical, %d High, %d Medium, %d Low, %d Informational).\n\n",
			total, critical, high, medium, low, info))
	}

	sb.WriteString("| Severity | Findings Count |\n")
	sb.WriteString("| :--- | :---: |\n")
	sb.WriteString(fmt.Sprintf("| 🔴 Critical | %d |\n", critical))
	sb.WriteString(fmt.Sprintf("| 🟠 High | %d |\n", high))
	sb.WriteString(fmt.Sprintf("| 🟡 Medium | %d |\n", medium))
	sb.WriteString(fmt.Sprintf("| 🔵 Low | %d |\n", low))
	sb.WriteString(fmt.Sprintf("| ⚪ Informational | %d |\n", info))
	if unrated > 0 {
		sb.WriteString(fmt.Sprintf("| ⚫ Unrated | %d |\n", unrated))
	}
	sb.WriteString(fmt.Sprintf("| **Total** | **%d** |\n\n", total))

	if unrated > 0 {
		sb.WriteString(fmt.Sprintf("> ⚠️ **%d finding(s) have a severity outside the recognized vocabulary** and are listed as Unrated. They are included in the total but cannot be ranked against a severity threshold.\n\n", unrated))
	}

	if staleCount > 0 {
		sb.WriteString(fmt.Sprintf("> ⏳ **%d of %d finding(s) are stale** — no recorded change for %s or more. Stale evidence is flagged, never hidden, and stays in the finding list below.\n\n",
			staleCount, total, decay.HumanizeDays(opts.Relevance.StaleAfter)))
	}

	if opts.Scoring.EnabledEffective() {
		var likelyFP, supported int
		for _, a := range triageAssessments {
			switch a.Label {
			case triage.LabelLikelyFalsePositive:
				likelyFP++
			case triage.LabelSupported:
				supported++
			}
		}
		if likelyFP > 0 || supported > 0 {
			sb.WriteString(fmt.Sprintf("> 🔎 **Cheap non-LLM triage:** %d finding(s) labeled likely-false-positive, %d supported. A label is a hint, never a suppression — every finding is still listed below.\n\n",
				likelyFP, supported))
		}
	}

	sb.WriteString("## Detailed Findings\n\n")
	if total == 0 {
		sb.WriteString("*No findings recorded.*\n\n")
	} else {
		for i, v := range opts.Vulns {
			// A severity outside the closed vocabulary is named Unrated in the
			// body too, so a finding the summary counts as unrated is not shown
			// here with a fabricated band.
			sevLabel := strings.ToUpper(strings.TrimSpace(v.Severity))
			if !database.IsKnownFindingSeverity(v.Severity) {
				sevLabel = "UNRATED"
			}
			sb.WriteString(fmt.Sprintf("### %d. [%s] %s\n\n", i+1, sevLabel, v.Title))
			if len(opts.Verdicts) > 0 {
				if verdict := strings.TrimSpace(opts.Verdicts[v.ID]); verdict != "" {
					sb.WriteString(fmt.Sprintf("- **Verification:** `%s` (non-LLM oracle)\n", strings.ToUpper(verdict)))
				}
			}
			sb.WriteString(fmt.Sprintf("- **Finding ID:** `%s`\n", v.ID))
			sb.WriteString(fmt.Sprintf("- **Severity:** `%s`\n", sevLabel))
			if v.Status != "" {
				sb.WriteString(fmt.Sprintf("- **Status:** `%s`\n", v.Status))
			}
			if v.Confidence != "" {
				sb.WriteString(fmt.Sprintf("- **Confidence:** `%s` (analysis-only)\n", strings.ToUpper(v.Confidence)))
			}
			if ann, ok := opts.Reliability.EffectiveConfidence(v.Confidence, opts.Verdicts[v.ID] == "verified", v.SourceModel); ok {
				note := fmt.Sprintf("- **Reliability:** `%s` (model tier: %s", strings.ToUpper(ann.Label), ann.Tier)
				if v.SourceModel != "" {
					note += fmt.Sprintf("; source model: %s", v.SourceModel)
				}
				note += ")"
				if ann.Discounted {
					note += " — lower than the agent's own confidence"
				}
				sb.WriteString(note + "\n")
			}
			// Age-based freshness: only rendered when the finding is stale, so a
			// report stays readable while a stale lead is impossible to miss.
			if opts.Relevance.Annotates() {
				observedAt := decay.Since(v.UpdatedAt, v.CreatedAt)
				if opts.Relevance.IsStale(observedAt, now) {
					sb.WriteString(fmt.Sprintf("- **Staleness:** ⚠️ stale — last recorded change %s (relevance %d/100)\n",
						observedAt.UTC().Format("2006-01-02"), opts.Relevance.Percent(observedAt, now)))
				}
			}
			if a, ok := triageAssessments[v.ID]; ok && a.Annotates() {
				sb.WriteString(fmt.Sprintf("- **Triage (heuristic):** `%s` — false-positive likelihood %d/100, priority %d/100\n",
					a.Label, a.FPLikelihood, a.Priority))
			}
			if v.Type != "" {
				sb.WriteString(fmt.Sprintf("- **Type / Taxonomy:** `%s`\n", v.Type))
			}
			if v.Target != "" {
				sb.WriteString(fmt.Sprintf("- **Target:** `%s`\n", v.Target))
			}
			if v.CVE != "" {
				cveStr := v.CVE
				if v.CWE != "" {
					cveStr += fmt.Sprintf(" (%s)", v.CWE)
				}
				sb.WriteString(fmt.Sprintf("- **CVE / Taxonomy:** `%s`\n", cveStr))
			} else if v.CWE != "" {
				sb.WriteString(fmt.Sprintf("- **CWE:** `%s`\n", v.CWE))
			}
			if v.CVSSScore > 0 || v.CVSSVector != "" {
				scoreStr := fmt.Sprintf("%.1f", v.CVSSScore)
				if v.CVSSVector != "" {
					scoreStr += fmt.Sprintf(" (`%s`)", v.CVSSVector)
				}
				sb.WriteString(fmt.Sprintf("- **CVSS v3.1 Score:** %s\n", scoreStr))
			}
			if v.EPSSScore > 0 {
				sb.WriteString(fmt.Sprintf("- **EPSS Probability:** `%.2f%%`\n", v.EPSSScore*100.0))
			}
			if v.KnownExploited {
				sb.WriteString("- **CISA KEV:** ⚠️ **YES (Actively Exploited in the Wild)**\n")
			}
			sb.WriteString("\n")

			if v.Description != "" {
				sb.WriteString("#### Description\n\n")
				sb.WriteString(v.Description + "\n\n")
			}
			if v.Preconditions != "" {
				sb.WriteString("#### Preconditions\n\n")
				sb.WriteString(v.Preconditions + "\n\n")
			}
			reproText, evidenceText := v.ReproSteps, v.Evidence
			if opts.RedactPoC {
				redEvidence, redRepro, digest, omitted := RedactPoC(v)
				evidenceText, reproText = redEvidence, redRepro
				if omitted > 0 {
					sb.WriteString(fmt.Sprintf("\n> 🛡️ **PoC redacted by policy** — %d bytes withheld (SHA-256 `%s`). Full evidence remains available in Kestrel.\n\n", omitted, digest))
				}
			}
			if reproText != "" {
				sb.WriteString("#### Steps to Reproduce\n\n")
				sb.WriteString(reproText + "\n\n")
			}
			if evidenceText != "" {
				sb.WriteString("#### Verbatim Evidence / Proof of Concept\n\n")
				sb.WriteString("```\n" + evidenceText + "\n```\n\n")
			}
			if v.Recommendation != "" {
				sb.WriteString("#### Remediation Recommendation\n\n")
				sb.WriteString(v.Recommendation + "\n\n")
			}
			sb.WriteString("---\n\n")
		}
	}

	if opts.Assessment != nil || (opts.Coverage != nil && !opts.Coverage.Empty()) {
		sb.WriteString("## Coverage & Assessment Completeness\n\n")
		if opts.Assessment != nil {
			state := "COMPLETE"
			if opts.Assessment.Incomplete() {
				state = "INCOMPLETE"
			}
			sb.WriteString(fmt.Sprintf("**Assessment state:** `%s`\n\n", state))
			sb.WriteString(opts.Assessment.Summary() + "\n\n")
			if reasons := opts.Assessment.Reasons(); len(reasons) > 0 {
				sb.WriteString("| Reason | Severity | Occurrences | Meaning |\n")
				sb.WriteString("| :--- | :---: | :---: | :--- |\n")
				for _, r := range reasons {
					sev := "Advisory"
					if r.Code.Hard() {
						sev = "Blocking"
					}
					sb.WriteString(fmt.Sprintf("| `%s` | %s | %d | %s |\n",
						r.Code, sev, r.Count, r.Code.SafeMessage()))
				}
				sb.WriteString("\n")
			}
		}
		if opts.Coverage != nil && !opts.Coverage.Empty() {
			sb.WriteString("### Coverage Ledger\n\n")
			sb.WriteString(opts.Coverage.Summary() + "\n\n")
			sb.WriteString("| Surface | Tested | Provenance | Observations | Notes |\n")
			sb.WriteString("| :--- | :---: | :--- | :---: | :--- |\n")
			for _, e := range opts.Coverage.Entries() {
				tested := "No"
				if e.Tested {
					tested = "Yes"
				}
				sb.WriteString(fmt.Sprintf("| `%s` | %s | `%s` | %d | %s |\n",
					e.Surface, tested, e.Provenance, e.Observations, e.Detail))
			}
			sb.WriteString("\n")
		}
	}

	if len(opts.Decisions) > 0 {
		sb.WriteString("## Decision Log\n\n")
		sb.WriteString("Structured record of the reasoning steps taken during this assessment (hypothesis → action → why → result).\n\n")
		for i, d := range opts.Decisions {
			if d == nil {
				continue
			}
			sb.WriteString(fmt.Sprintf("### %d. %s\n\n", i+1, firstNonEmpty(d.Action, d.Hypothesis, "Decision")))
			if d.Hypothesis != "" {
				sb.WriteString(fmt.Sprintf("- **Hypothesis:** %s\n", d.Hypothesis))
			}
			if d.Action != "" {
				sb.WriteString(fmt.Sprintf("- **Action:** %s\n", d.Action))
			}
			if d.Rationale != "" {
				sb.WriteString(fmt.Sprintf("- **Why:** %s\n", d.Rationale))
			}
			if d.Result != "" {
				sb.WriteString(fmt.Sprintf("- **Result:** %s\n", d.Result))
			}
			sb.WriteString(fmt.Sprintf("- **Recorded:** %s\n\n", d.CreatedAt.UTC().Format("2006-01-02 15:04:05 UTC")))
		}
	}

	if len(opts.TestObjects) > 0 {
		leftBehind := 0
		for _, o := range opts.TestObjects {
			if o != nil && o.Status != database.TestObjectStatusCleaned {
				leftBehind++
			}
		}
		sb.WriteString("## Test-Object Registry\n\n")
		sb.WriteString("Stateful objects created on the target during this assessment and their teardown status. ")
		if leftBehind > 0 {
			sb.WriteString(fmt.Sprintf("**%d of %d are not confirmed cleaned** — verify and remove them, or record why they were intentionally left.\n\n", leftBehind, len(opts.TestObjects)))
		} else {
			sb.WriteString("All tracked objects are confirmed cleaned.\n\n")
		}
		sb.WriteString("| Kind | Identifier | Status | Cleanup |\n")
		sb.WriteString("|---|---|---|---|\n")
		for _, o := range opts.TestObjects {
			if o == nil {
				continue
			}
			cleanupText := o.CleanupHint
			if strings.TrimSpace(cleanupText) == "" {
				cleanupText = "—"
			}
			sb.WriteString(fmt.Sprintf("| %s | %s | %s | %s |\n",
				mdTableSafe(o.Kind), mdTableSafe(o.Identifier), string(o.Status), mdTableSafe(cleanupText)))
		}
		sb.WriteString("\n")
	}

	if len(opts.ToolExecutions) > 0 {
		sb.WriteString("## Tool Execution & Verbatim Forensic Log\n\n")
		sb.WriteString("The following verbatim tool execution records document the commands, arguments, timestamps, and stdout/stderr outputs captured during the assessment.\n\n")

		for i, exec := range opts.ToolExecutions {
			durationStr := ""
			if exec.Duration > 0 {
				durationStr = fmt.Sprintf(" (Duration: %s)", exec.Duration.Round(time.Millisecond))
			}
			sb.WriteString(fmt.Sprintf("### %d. Tool: `%s` [%s]\n\n", i+1, exec.ToolName, strings.ToUpper(exec.Status)))
			sb.WriteString(fmt.Sprintf("- **Execution ID:** `%s`\n", exec.ID))
			sb.WriteString(fmt.Sprintf("- **Timestamp:** %s%s\n", exec.StartTime.UTC().Format("2006-01-02 15:04:05 UTC"), durationStr))
			sb.WriteString(fmt.Sprintf("- **Status:** `%s`\n\n", exec.Status))

			argsJSON := "{}"
			if len(exec.Arguments) > 0 {
				if b, err := json.MarshalIndent(exec.Arguments, "", "  "); err == nil {
					argsJSON = string(b)
				}
			}
			sb.WriteString("#### Arguments\n\n```json\n" + argsJSON + "\n```\n\n")

			var outTexts []string
			if exec.Result != nil {
				for _, c := range exec.Result.Content {
					if c.Text != "" {
						outTexts = append(outTexts, c.Text)
					}
				}
			}
			if len(outTexts) == 0 && exec.PartialOutput != "" {
				outTexts = append(outTexts, exec.PartialOutput)
			}
			if len(outTexts) > 0 {
				sb.WriteString("#### Standard Output / Result\n\n```\n" + strings.Join(outTexts, "\n") + "\n```\n\n")
			}
			if exec.Error != "" {
				sb.WriteString("#### Standard Error / Diagnostics\n\n```\n" + exec.Error + "\n```\n\n")
			}
			sb.WriteString("---\n\n")
		}
	}

	sb.WriteString("*Generated by [Kestrel](https://github.com/AMG555/Kestrel) — Self-hosted pentest workbench for small teams.*\n")
	return sb.String()
}

// renderAuthorizationSection writes the authorization receipt block: who
// granted permission, over which exact scope text, for what window, and whether
// that grant was still in force when the artifact was produced.
func renderAuthorizationSection(sb *strings.Builder, a *AuthorizationEvidence) {
	r := a.Receipt
	status := strings.TrimSpace(string(a.Verdict.Status))
	if status == "" {
		status = "unknown"
	}
	mark := "❌"
	if a.Verdict.OK {
		mark = "✅"
	}

	sb.WriteString("## Authorization\n\n")
	sb.WriteString(fmt.Sprintf("**Status at export:** %s `%s` — %s\n\n", mark, status, a.Verdict.Reason))

	sb.WriteString("| Field | Value |\n")
	sb.WriteString("| :--- | :--- |\n")
	sb.WriteString(fmt.Sprintf("| Authorized by | %s |\n", mdTableSafe(r.AuthorizedBy)))
	if r.Organization != "" {
		sb.WriteString(fmt.Sprintf("| Organization | %s |\n", mdTableSafe(r.Organization)))
	}
	if r.Engagement != "" {
		sb.WriteString(fmt.Sprintf("| Engagement | %s |\n", mdTableSafe(r.Engagement)))
	}
	targets := make([]string, 0, len(r.Targets))
	for _, t := range r.Targets {
		targets = append(targets, "`"+mdTableSafe(t)+"`")
	}
	sb.WriteString(fmt.Sprintf("| Authorized targets | %s |\n", strings.Join(targets, ", ")))
	if r.ScopeFile != "" || r.ScopeDigest != "" {
		scope := mdTableSafe(r.ScopeFile)
		if scope == "" {
			scope = "(not recorded)"
		}
		if r.ScopeDigest != "" {
			scope += " — `" + r.ScopeDigest + "`"
		}
		sb.WriteString(fmt.Sprintf("| Scope document | %s |\n", scope))
	}
	if r.TermsFile != "" || r.TermsDigest != "" {
		terms := mdTableSafe(r.TermsFile)
		if terms == "" {
			terms = "(not recorded)"
		}
		if r.TermsDigest != "" {
			terms += " — `" + r.TermsDigest + "`"
		}
		sb.WriteString(fmt.Sprintf("| Terms / rules of engagement | %s |\n", terms))
	}
	validity := r.ValidFrom.UTC().Format("2006-01-02 15:04 UTC")
	if !r.ExpiresAt.IsZero() {
		validity += " → " + r.ExpiresAt.UTC().Format("2006-01-02 15:04 UTC")
	} else {
		validity += " → (no expiry recorded)"
	}
	sb.WriteString(fmt.Sprintf("| Validity window | %s |\n", validity))
	sb.WriteString(fmt.Sprintf("| Receipt | `%s` |\n", r.ID))
	if a.Verdict.RevokedAt != "" {
		sb.WriteString(fmt.Sprintf("| Revoked | %s |\n", a.Verdict.RevokedAt))
	}
	recorded := r.CreatedAt.UTC().Format("2006-01-02 15:04 UTC")
	if r.RecordedBy != "" {
		recorded += " by " + mdTableSafe(r.RecordedBy)
	}
	sb.WriteString(fmt.Sprintf("| Recorded | %s |\n", recorded))
	sb.WriteString("\n")

	if strings.TrimSpace(r.Attestation) != "" {
		sb.WriteString("> " + strings.ReplaceAll(strings.TrimSpace(r.Attestation), "\n", "\n> ") + "\n\n")
	}
	if r.Note != "" {
		sb.WriteString("Note: " + mdTableSafe(r.Note) + "\n\n")
	}
}

// firstNonEmpty returns the first non-blank argument, or "" if all are blank.
// buildTriageAssessments scores every finding once, keyed by finding ID. A
// duplicate count is derived from the stable fingerprint so a repeated finding
// raises the false-positive likelihood; it is computed from the report's own
// finding set, never from hidden state.
func buildTriageAssessments(opts MarkdownReportOptions, now time.Time) map[string]triage.Assessment {
	dup := make(map[string]int, len(opts.Vulns))
	for _, v := range opts.Vulns {
		dup[FindingFingerprint(v)]++
	}
	out := make(map[string]triage.Assessment, len(opts.Vulns))
	for _, v := range opts.Vulns {
		stale := false
		if opts.Relevance.Annotates() {
			stale = opts.Relevance.IsStale(decay.Since(v.UpdatedAt, v.CreatedAt), now)
		}
		out[v.ID] = opts.Scoring.Assess(triageSignals(v, opts.Verdicts[v.ID], dup[FindingFingerprint(v)]-1, stale))
	}
	return out
}

// triageSignals reads the finding's own recorded fields into the scorer's input.
func triageSignals(v *database.Vulnerability, verdict string, duplicateCount int, stale bool) triage.Signals {
	evidence := strings.TrimSpace(v.Evidence)
	return triage.Signals{
		Severity:        v.Severity,
		Status:          v.Status,
		HasEvidence:     evidence != "",
		EvidenceRunes:   utf8.RuneCountInString(evidence),
		HasReproduction: strings.TrimSpace(v.ReproSteps) != "",
		HasCVSS:         v.CVSSScore > 0 || strings.TrimSpace(v.CVSSVector) != "",
		HasRemediation:  strings.TrimSpace(v.Recommendation) != "",
		Verdict:         verdict,
		DuplicateCount:  duplicateCount,
		Unrated:         !database.IsKnownFindingSeverity(v.Severity),
		Stale:           stale,
	}
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// mdTableSafe makes a value safe to place inside a Markdown table cell: pipes
// become escaped pipes and newlines become spaces so a target-controlled string
// cannot break the table layout.
func mdTableSafe(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}
