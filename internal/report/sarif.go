package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"kestrel/internal/database"
	"kestrel/internal/decay"
	"kestrel/internal/modeltier"
	"kestrel/internal/runstate"
	"kestrel/internal/triage"
)

const (
	// SARIFVersion defines the supported OASIS SARIF version
	SARIFVersion = "2.1.0"
	// SARIFSchemaURL defines the canonical schema URI for validation
	SARIFSchemaURL = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"
	// ToolName defines the analyzer driver name
	ToolName = "Kestrel"
	// ToolInformationURI links to the repository
	ToolInformationURI = "https://github.com/AMG555/Kestrel"
	// DefaultToolVersion is the fallback if build version is unset
	DefaultToolVersion = "1.0.0"
)

// SARIFReport represents the root container of an OASIS SARIF 2.1.0 log
type SARIFReport struct {
	Schema  string `json:"$schema"`
	Version string `json:"version"`
	Runs    []Run  `json:"runs"`
}

// Run describes a single invocation of the analysis tool
type Run struct {
	Tool        Tool                   `json:"tool"`
	Invocations []Invocation           `json:"invocations,omitempty"`
	Results     []Result               `json:"results"`
	Properties  map[string]interface{} `json:"properties,omitempty"`
}

// Invocation records metadata about a single run, including whether the run
// completed successfully. Consumers use executionSuccessful=false to decide that
// an empty result set does NOT mean "clean". Tool execution notifications carry
// the assessment's incompleteness reasons.
type Invocation struct {
	ExecutionSuccessful        bool           `json:"executionSuccessful"`
	ToolExecutionNotifications []Notification `json:"toolExecutionNotifications,omitempty"`
	CommandLine                string         `json:"commandLine,omitempty"`
	StartTimeUtc               string         `json:"startTimeUtc,omitempty"`
	EndTimeUtc                 string         `json:"endTimeUtc,omitempty"`
	Properties                 map[string]any `json:"properties,omitempty"`
}

// Notification reports a condition during a run. Level is one of
// "error", "warning", "note", "none"; a hard incompleteness reason is reported
// at "error" level so it cannot be mistaken for a clean run.
type Notification struct {
	Level   string             `json:"level,omitempty"`
	Message MultiformatMessage `json:"message"`
}

// Tool describes the analysis tool that produced the run
type Tool struct {
	Driver Driver `json:"driver"`
}

// Driver represents the primary tool component
type Driver struct {
	Name           string `json:"name"`
	Version        string `json:"version"`
	InformationURI string `json:"informationUri,omitempty"`
	Rules          []Rule `json:"rules"`
}

// Rule describes a vulnerability class or inspection rule
type Rule struct {
	ID                   string                  `json:"id"`
	Name                 string                  `json:"name,omitempty"`
	ShortDescription     *MultiformatMessage     `json:"shortDescription,omitempty"`
	FullDescription      *MultiformatMessage     `json:"fullDescription,omitempty"`
	Help                 *MultiformatMessage     `json:"help,omitempty"`
	DefaultConfiguration *ReportingConfiguration `json:"defaultConfiguration,omitempty"`
	Properties           map[string]interface{}  `json:"properties,omitempty"`
}

// ReportingConfiguration defines rule default severity
type ReportingConfiguration struct {
	Level string `json:"level"` // "error", "warning", "note", "none"
}

// MultiformatMessage supports plain text and markdown representations
type MultiformatMessage struct {
	Text     string `json:"text"`
	Markdown string `json:"markdown,omitempty"`
}

// Result describes a single finding or vulnerability detected
type Result struct {
	RuleID              string                 `json:"ruleId"`
	RuleIndex           int                    `json:"ruleIndex"`
	Level               string                 `json:"level"` // "error", "warning", "note", "none"
	Message             MultiformatMessage     `json:"message"`
	Locations           []Location             `json:"locations,omitempty"`
	PartialFingerprints map[string]string      `json:"partialFingerprints,omitempty"`
	Suppressions        []Suppression          `json:"suppressions,omitempty"`
	Properties          map[string]interface{} `json:"properties,omitempty"`
}

// Suppression marks a result as intentionally accepted (for example a confirmed
// false positive). SARIF 2.1.0 consumers such as GitHub code scanning honor it.
type Suppression struct {
	Kind          string `json:"kind"` // "inSource" | "external"
	Justification string `json:"justification,omitempty"`
	Status        string `json:"status,omitempty"` // "accepted" | "underReview" | "rejected"
}

// Location specifies the target location of a finding
type Location struct {
	PhysicalLocation *PhysicalLocation `json:"physicalLocation,omitempty"`
	LogicalLocations []LogicalLocation `json:"logicalLocations,omitempty"`
}

// PhysicalLocation points to a file, endpoint, or artifact
type PhysicalLocation struct {
	ArtifactLocation ArtifactLocation `json:"artifactLocation"`
	Region           *Region          `json:"region,omitempty"`
}

// ArtifactLocation holds the file URI or URL
type ArtifactLocation struct {
	URI       string `json:"uri"`
	URIBaseID string `json:"uriBaseId,omitempty"`
}

// Region identifies line and column ranges
type Region struct {
	StartLine   int `json:"startLine,omitempty"`
	StartColumn int `json:"startColumn,omitempty"`
	EndLine     int `json:"endLine,omitempty"`
	EndColumn   int `json:"endColumn,omitempty"`
}

// LogicalLocation holds structured endpoint / symbol info
type LogicalLocation struct {
	Name               string `json:"name"`
	FullyQualifiedName string `json:"fullyQualifiedName,omitempty"`
	Kind               string `json:"kind,omitempty"`
}

// MapSeverityToLevel translates a known Kestrel severity to a SARIF level and
// security-severity score. A severity outside the closed vocabulary has no
// honest mapping: the score is empty so no `security-severity` is emitted (a
// fabricated "5.0" would silently bucket the finding as Medium), and the level
// is "none" rather than "warning" so the result asserts no severity band it
// cannot justify. Callers mark such a result as unrated explicitly instead.
func MapSeverityToLevel(severity string) (level string, securityScore string) {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical":
		return "error", "9.0"
	case "high":
		return "error", "7.5"
	case "medium":
		return "warning", "5.0"
	case "low":
		return "note", "2.5"
	case "info":
		return "note", "1.0"
	default:
		return "none", ""
	}
}

// severityDisplayLabel renders a severity for a human-facing message without
// inventing a band: a value outside the closed vocabulary (or empty) is shown
// as UNRATED rather than as "[]" or a fabricated Informational.
func severityDisplayLabel(severity string) string {
	if !database.IsKnownFindingSeverity(severity) {
		return "UNRATED"
	}
	return strings.ToUpper(strings.TrimSpace(severity))
}

// ParseTargetLocation converts a target string into a SARIF Location object
func ParseTargetLocation(target string) Location {
	t := strings.TrimSpace(target)
	if t == "" {
		t = "unknown-target"
	}

	// Check if target is a web URL
	if strings.HasPrefix(t, "http://") || strings.HasPrefix(t, "https://") {
		loc := Location{
			PhysicalLocation: &PhysicalLocation{
				ArtifactLocation: ArtifactLocation{
					URI: t,
				},
			},
		}
		if parsed, err := url.Parse(t); err == nil && parsed.Path != "" {
			loc.LogicalLocations = []LogicalLocation{
				{
					Name:               parsed.Path,
					FullyQualifiedName: t,
					Kind:               "endpoint",
				},
			}
		}
		return loc
	}

	// Check for file path with line/column (e.g. "internal/app.go:42" or "src/index.js:10:5")
	parts := strings.Split(t, ":")
	if len(parts) >= 2 {
		filePath := strings.ReplaceAll(parts[0], "\\", "/")
		if line, err := strconv.Atoi(parts[1]); err == nil && line > 0 {
			region := &Region{StartLine: line}
			if len(parts) >= 3 {
				if col, err := strconv.Atoi(parts[2]); err == nil && col > 0 {
					region.StartColumn = col
				}
			}
			return Location{
				PhysicalLocation: &PhysicalLocation{
					ArtifactLocation: ArtifactLocation{
						URI:       filePath,
						URIBaseID: "%SRCROOT%",
					},
					Region: region,
				},
			}
		}
	}

	// Plain file or host path
	normPath := strings.ReplaceAll(t, "\\", "/")
	return Location{
		PhysicalLocation: &PhysicalLocation{
			ArtifactLocation: ArtifactLocation{
				URI:       normPath,
				URIBaseID: "%SRCROOT%",
			},
		},
	}
}

// NormalizeRuleID ensures a non-empty, standardized rule identifier
func NormalizeRuleID(vulnType, title string) string {
	vt := strings.TrimSpace(vulnType)
	if vt != "" {
		return vt
	}
	t := strings.TrimSpace(title)
	if t != "" {
		// Replace spaces with hyphen and cap length
		clean := strings.Map(func(r rune) rune {
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
				return r
			}
			return '-'
		}, t)
		clean = strings.Trim(clean, "-")
		if clean != "" {
			if len(clean) > 64 {
				clean = clean[:64]
			}
			return clean
		}
	}
	return "KESTREL-VULN"
}

// RunOptions carries optional run metadata used to enrich a SARIF log. The zero
// value produces a minimal, valid SARIF document (backwards compatible with
// earlier exports that had no assessment context).
type RunOptions struct {
	ToolVersion string
	// Assessment, when non-nil, drives the invocation's executionSuccessful flag
	// and its tool execution notifications. A hard reason forces
	// executionSuccessful=false so an incomplete run is never read as clean.
	Assessment *runstate.Assessment
	// Coverage, when non-nil, is attached to the run properties and its gaps are
	// reflected in the assessment.
	Coverage *runstate.Coverage
	// CommandLine is the invocation that produced the log, for provenance.
	CommandLine string
	StartTime   time.Time
	EndTime     time.Time
	// Suppressions maps a finding fingerprint (see FindingFingerprint) to a
	// justification. Matching results are emitted with a SARIF suppression so
	// downstream consumers treat them as accepted rather than new alerts.
	Suppressions map[string]string
	// Verdicts maps a vulnerability ID to a non-LLM verification verdict
	// ("verified", "refuted", "inconclusive"). Matching results carry it as a
	// property so consumers can distinguish proven findings from possibilities.
	Verdicts map[string]string
	// VerifiedOnly, when set, marks every result that is not proven by the
	// non-LLM oracle with an `analysisOnly` property. It gives the CI gate a
	// machine-readable way to separate demonstrated findings from
	// analysis-only ones, so a build cannot be failed by an unproven guess.
	VerifiedOnly bool
	// RedactPoC, when set, applies a "describe, don't embed" policy: the literal
	// PoC-bearing fields (evidence and reproduction steps) are replaced with a
	// fixed placeholder plus a content digest, so a shared SARIF log cannot be
	// replayed as a working exploit. The finding is still reported in full.
	RedactPoC bool
	// Reliability, when enabled, annotates each inferential finding with a
	// machine-derived confidence cap based on the model that produced it (see
	// internal/modeltier). A zero-value policy annotates nothing.
	Reliability modeltier.Policy
	// Relevance, when enabled, annotates each result with an age-based freshness
	// signal: a `relevance` score (0-100, half-life decay) and `stale: true` once
	// the evidence is older than the staleness threshold. It is a separate
	// property — severity is untouched — so a consumer can gate on freshness
	// deliberately while the result itself is still exported in full.
	Relevance decay.Policy
	// Now is the reference time for age-based annotations. Zero means
	// time.Now().UTC().
	Now time.Time
	// Authorization, when set, records the receipt that authorized the
	// engagement (and its verdict) on the invocation, so a consumer can see that
	// the run was performed under a recorded permission rather than assumed one.
	Authorization *AuthorizationEvidence
	// Scoring attaches a cheap, deterministic, non-LLM triage label to each
	// result: a false-positive likelihood, a relative priority and a closed label
	// (see internal/triage). A zero-value policy annotates nothing. A label is a
	// hint, never a suppression: the result is always exported in full.
	Scoring triage.Policy
}

// GenerateSARIF transforms a slice of Kestrel database vulnerabilities into a
// SARIF 2.1.0 report. It is the assessment-free convenience wrapper.
func GenerateSARIF(vulns []*database.Vulnerability, toolVersion string) *SARIFReport {
	return GenerateSARIFReport(vulns, RunOptions{ToolVersion: toolVersion})
}

// GenerateSARIFReport builds a SARIF 2.1.0 report with full run provenance.
// The output is valid even when there are no findings (rules and results are
// emitted as empty arrays, never null), and an incomplete assessment is encoded
// as executionSuccessful=false with error-level notifications.
func GenerateSARIFReport(vulns []*database.Vulnerability, opts RunOptions) *SARIFReport {
	toolVersion := opts.ToolVersion
	if toolVersion == "" {
		toolVersion = DefaultToolVersion
	}

	assessment := opts.Assessment
	if assessment != nil && opts.Coverage != nil {
		ObserveCoverage(assessment, opts.Coverage)
	}

	// One reference instant for every age-based annotation, so results in a
	// single log age against the same clock.
	now := opts.Now
	if now.IsZero() {
		now = opts.StartTime
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	rules := make([]Rule, 0)
	ruleIndexMap := make(map[string]int)
	results := make([]Result, 0, len(vulns))

	// Cheap non-LLM triage (see internal/triage): a repeated fingerprint raises
	// the false-positive likelihood. Counted from this log's own findings.
	dupCounts := map[string]int{}
	if opts.Scoring.EnabledEffective() {
		for _, v := range vulns {
			if v == nil {
				continue
			}
			dupCounts[FindingFingerprint(v)]++
		}
	}

	for _, v := range vulns {
		if v == nil {
			continue
		}

		ruleID := NormalizeRuleID(v.Type, v.Title)
		unrated := !database.IsKnownFindingSeverity(v.Severity)
		level, score := MapSeverityToLevel(v.Severity)
		cvss := DefaultCVSSForSeverity(v.Severity)

		idx, exists := ruleIndexMap[ruleID]
		if !exists {
			idx = len(rules)
			ruleIndexMap[ruleID] = idx

			ruleName := v.Title
			if ruleName == "" {
				ruleName = ruleID
			}

			ruleDesc := v.Description
			if ruleDesc == "" {
				ruleDesc = v.Title
			}

			helpText := v.Recommendation
			if helpText == "" {
				helpText = "Review identified component and apply security hardening."
			}

			ruleProps := map[string]interface{}{
				"tags": []string{
					"security",
					strings.ToLower(ruleID),
				},
			}
			if score != "" {
				ruleProps["security-severity"] = score
			}
			if unrated {
				// A finding Kestrel cannot rate is named as such rather than
				// given a fabricated CVSS band.
				ruleProps["kestrel-severity-unrated"] = true
			} else {
				ruleProps["cvss-score"] = cvss.Score
				ruleProps["cvss-vector"] = cvss.Vector
			}

			rules = append(rules, Rule{
				ID:   ruleID,
				Name: ruleName,
				ShortDescription: &MultiformatMessage{
					Text: ruleName,
				},
				FullDescription: &MultiformatMessage{
					Text: ruleDesc,
				},
				Help: &MultiformatMessage{
					Text:     helpText,
					Markdown: fmt.Sprintf("### Recommendation\n%s", helpText),
				},
				DefaultConfiguration: &ReportingConfiguration{
					Level: level,
				},
				Properties: ruleProps,
			})
		}

		msgText := v.Description
		if msgText == "" {
			msgText = v.Title
		}

		resultProps := map[string]interface{}{
			"id":                v.ID,
			"severity":          v.Severity,
			"status":            v.Status,
			"evidence":          v.Evidence,
			"reproductionSteps": v.ReproSteps,
			"impact":            v.Impact,
			"preconditions":     v.Preconditions,
		}
		if unrated {
			// Surfaced, never laundered: a consumer sees that Kestrel could not
			// rate this finding instead of a fabricated CVSS band.
			resultProps["severityUnrated"] = true
		} else {
			resultProps["cvss-score"] = cvss.Score
			resultProps["cvss-vector"] = cvss.Vector
		}
		// "Describe, don't embed": replace the raw PoC text with a placeholder
		// and record a digest of what was withheld. The result stays triageable
		// but a shared log cannot be replayed as an exploit.
		if opts.RedactPoC {
			evidence, repro, digest, omitted := RedactPoC(v)
			resultProps["evidence"] = evidence
			resultProps["reproductionSteps"] = repro
			if omitted > 0 {
				resultProps["pocOmitted"] = true
				resultProps["pocDigest"] = digest
				resultProps["pocBytes"] = omitted
			}
		}
		if v.ProjectID != "" {
			resultProps["projectId"] = v.ProjectID
		}
		if v.ConversationID != "" {
			resultProps["conversationId"] = v.ConversationID
		}
		if v.Confidence != "" {
			resultProps["confidence"] = v.Confidence
		}
		if len(opts.Verdicts) > 0 {
			if verdict, ok := opts.Verdicts[v.ID]; ok && verdict != "" {
				resultProps["verification"] = verdict
			}
		}
		// Under the verified-only policy a result that the oracle did not prove
		// is labeled as analysis-only so consumers can keep it separate from a
		// demonstrated finding instead of treating every result alike.
		if opts.VerifiedOnly && opts.Verdicts[v.ID] != "verified" {
			resultProps["analysisOnly"] = true
		}
		// Machine-derived reliability: cap an inferential finding's confidence by
		// the tier of the model that produced it, so a finding a cheap model
		// inferred is not read the same as one a strong model stood behind. The
		// agent's own confidence is left untouched; the cap is a separate field.
		if ann, ok := opts.Reliability.EffectiveConfidence(v.Confidence, opts.Verdicts[v.ID] == "verified", v.SourceModel); ok {
			resultProps["reliability"] = ann.Label
			resultProps["modelTier"] = string(ann.Tier)
			if v.SourceModel != "" {
				resultProps["sourceModel"] = v.SourceModel
			}
			if ann.Discounted {
				resultProps["reliabilityDiscounted"] = true
			}
		}
		// Age-based freshness: a separate property, never a severity change, so a
		// consumer can gate on staleness deliberately while the result stays.
		if opts.Relevance.Annotates() {
			observedAt := decay.Since(v.UpdatedAt, v.CreatedAt)
			if !observedAt.IsZero() {
				resultProps["relevance"] = opts.Relevance.Percent(observedAt, now)
				resultProps["observedAt"] = observedAt.UTC().Format(time.RFC3339)
				if opts.Relevance.IsStale(observedAt, now) {
					resultProps["stale"] = true
				}
			}
		}
		// Cheap, labeled, non-LLM triage. A separate property, never a
		// suppression: the result is still exported in full.
		if opts.Scoring.EnabledEffective() {
			stale := false
			if opts.Relevance.Annotates() {
				stale = opts.Relevance.IsStale(decay.Since(v.UpdatedAt, v.CreatedAt), now)
			}
			a := opts.Scoring.Assess(triageSignals(v, opts.Verdicts[v.ID], dupCounts[FindingFingerprint(v)]-1, stale))
			if a.Annotates() {
				resultProps["triage"] = map[string]interface{}{
					"label":        a.Label,
					"fpLikelihood": a.FPLikelihood,
					"priority":     a.Priority,
				}
			}
		}

		loc := ParseTargetLocation(v.Target)

		fingerprint := resultFingerprint(v, ruleID)
		var suppressions []Suppression
		if len(opts.Suppressions) > 0 {
			if just, ok := opts.Suppressions[fingerprint]; ok {
				suppressions = []Suppression{{
					Kind:          "external",
					Justification: just,
					Status:        "accepted",
				}}
			}
		}

		results = append(results, Result{
			RuleID:    ruleID,
			RuleIndex: idx,
			Level:     level,
			Message: MultiformatMessage{
				Text: fmt.Sprintf("[%s] %s: %s", severityDisplayLabel(v.Severity), v.Title, msgText),
			},
			Locations:           []Location{loc},
			PartialFingerprints: map[string]string{FingerprintKey: fingerprint},
			Suppressions:        suppressions,
			Properties:          resultProps,
		})
	}

	runProps := map[string]interface{}{}
	if opts.Coverage != nil {
		runProps["coverage"] = opts.Coverage.Map()
	}

	invocation := Invocation{
		ExecutionSuccessful: opts.Assessment == nil || !opts.Assessment.Incomplete(),
		CommandLine:         opts.CommandLine,
	}
	if opts.Assessment != nil {
		invocation.ToolExecutionNotifications = SARIFNotifications(opts.Assessment)
	}
	if !opts.StartTime.IsZero() {
		invocation.StartTimeUtc = opts.StartTime.UTC().Format(time.RFC3339)
	}
	if !opts.EndTime.IsZero() {
		invocation.EndTimeUtc = opts.EndTime.UTC().Format(time.RFC3339)
	}
	if opts.Assessment != nil {
		runProps["assessment"] = opts.Assessment.Map()
	}
	if a := opts.Authorization; a != nil && a.Receipt != nil {
		invocation.Properties = map[string]any{
			"authorization": map[string]any{
				"receiptId":    a.Receipt.ID,
				"authorizedBy": a.Receipt.AuthorizedBy,
				"targets":      a.Receipt.Targets,
				"validFrom":    a.Receipt.ValidFrom.UTC().Format(time.RFC3339),
				"expiresAt":    formatOptionalTime(a.Receipt.ExpiresAt),
				"scopeDigest":  a.Receipt.ScopeDigest,
				"termsDigest":  a.Receipt.TermsDigest,
				"status":       string(a.Verdict.Status),
				"verdictOk":    a.Verdict.OK,
			},
		}
	}

	run := Run{
		Tool: Tool{
			Driver: Driver{
				Name:           ToolName,
				Version:        toolVersion,
				InformationURI: ToolInformationURI,
				Rules:          rules,
			},
		},
		Invocations: []Invocation{invocation},
		Results:     results,
	}
	if len(runProps) > 0 {
		run.Properties = runProps
	}

	return &SARIFReport{
		Schema:  SARIFSchemaURL,
		Version: SARIFVersion,
		Runs:    []Run{run},
	}
}

// FingerprintKey namespaces the stable per-finding partial fingerprint used to
// reduce alert churn across repeated scans.
const FingerprintKey = "kestrel/v1"

// resultFingerprint derives a stable identifier from the rule, the normalized
// target and the title, so the same finding yields the same fingerprint across
// scans even when volatile fields (IDs, timestamps) change.
func resultFingerprint(v *database.Vulnerability, ruleID string) string {
	basis := strings.Join([]string{
		strings.ToLower(strings.TrimSpace(ruleID)),
		database.NormalizeTargetForFingerprint(v.Target),
		strings.ToLower(strings.TrimSpace(v.Title)),
	}, "\x00")
	sum := sha256.Sum256([]byte(basis))
	return hex.EncodeToString(sum[:16])
}

// FindingFingerprint returns the same stable fingerprint that generated SARIF
// results carry in partialFingerprints, so callers can key suppressions and
// other cross-scan state off it.
func FindingFingerprint(v *database.Vulnerability) string {
	if v == nil {
		return ""
	}
	return resultFingerprint(v, NormalizeRuleID(v.Type, v.Title))
}

// ToJSON serializes vulnerabilities directly into SARIF JSON bytes
func ToJSON(vulns []*database.Vulnerability, toolVersion string, pretty bool) ([]byte, error) {
	return ToJSONReport(vulns, RunOptions{ToolVersion: toolVersion}, pretty)
}

// ToJSONReport serializes vulnerabilities into SARIF JSON bytes with run metadata.
func ToJSONReport(vulns []*database.Vulnerability, opts RunOptions, pretty bool) ([]byte, error) {
	sarifReport := GenerateSARIFReport(vulns, opts)
	if pretty {
		return json.MarshalIndent(sarifReport, "", "  ")
	}
	return json.Marshal(sarifReport)
}

func formatOptionalTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}
