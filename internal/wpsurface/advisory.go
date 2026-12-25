package wpsurface

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Advisory matching bounds. The catalog is always caller supplied; this
// package never bundles, downloads or queries an external vulnerability
// database.
const (
	// MaxAdvisories bounds how many caller-supplied advisory entries are
	// accepted or inspected.
	MaxAdvisories = 256
	// MaxAffectedVersions bounds explicit affected-version entries per rule.
	MaxAffectedVersions = 32
	// MaxAdvisoryReferences bounds reference URLs per rule.
	MaxAdvisoryReferences = 8
	// MaxAdvisoryReferencesBytes bounds each reference URL length.
	MaxAdvisoryReferencesBytes = 2048

	maxAdvisoryMatches = 100
	maxVersionSegments = 8
	maxVersionPartLen  = 6
)

// Closed advisory component kinds.
const (
	AdvisoryKindCore   = "core"
	AdvisoryKindPlugin = "plugin"
	AdvisoryKindTheme  = "theme"
)

// Closed advisory match statuses.
const (
	AdvisoryPotentiallyAffected = "potentially_affected"
	AdvisoryNotEvaluated        = "not_evaluated"
)

// Closed advisory match reasons for entries that could not be evaluated.
const (
	AdvisoryReasonVersionMissing    = "version_missing"
	AdvisoryReasonVersionNotNumeric = "version_not_numeric"
)

var (
	advisoryIDRE       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$`)
	advisoryCWERE      = regexp.MustCompile(`^CWE-\d{1,5}$`)
	advisorySeverities = map[string]bool{
		"info": true, "low": true, "medium": true, "high": true, "critical": true,
	}
)

// Advisory is one caller-supplied offline advisory rule. Version ranges use
// numeric dotted versions only: Introduced is an inclusive lower bound and
// Fixed is an exclusive upper bound; AffectedVersions lists exact versions.
// At least one of Fixed or AffectedVersions is required. No field triggers
// network or filesystem I/O.
type Advisory struct {
	ID               string   `json:"id"`
	Component        string   `json:"component"`
	Kind             string   `json:"kind"`
	Introduced       string   `json:"introduced,omitempty"`
	Fixed            string   `json:"fixed,omitempty"`
	AffectedVersions []string `json:"affected_versions,omitempty"`
	Severity         string   `json:"severity,omitempty"`
	CWE              string   `json:"cwe,omitempty"`
	References       []string `json:"references,omitempty"`
}

// AdvisoryMatch is one bounded observation from correlating a caller-supplied
// advisory catalog with passively observed component/version hints. It is a
// triage hint, not proof that the observed version is active or vulnerable.
type AdvisoryMatch struct {
	AdvisoryID      string   `json:"advisory_id"`
	Component       string   `json:"component"`
	Kind            string   `json:"kind"`
	ObservedVersion string   `json:"observed_version,omitempty"`
	VersionSource   string   `json:"version_source,omitempty"`
	ComponentStatus string   `json:"component_status,omitempty"`
	Status          string   `json:"status"`
	Reason          string   `json:"reason,omitempty"`
	MatchedRange    string   `json:"matched_range,omitempty"`
	Confidence      string   `json:"confidence"`
	Severity        string   `json:"severity,omitempty"`
	CWE             string   `json:"cwe,omitempty"`
	References      []string `json:"references,omitempty"`
}

// NormalizeAdvisories validates and canonicalizes a caller-supplied advisory
// catalog. It returns an actionable error naming the first invalid entry and
// never reads files or performs network requests.
func NormalizeAdvisories(in []Advisory) ([]Advisory, error) {
	if len(in) > MaxAdvisories {
		return nil, fmt.Errorf("advisory catalog must contain at most %d entries", MaxAdvisories)
	}
	out := make([]Advisory, 0, len(in))
	for i, raw := range in {
		normalized, err := normalizeAdvisory(raw)
		if err != nil {
			return nil, fmt.Errorf("advisories[%d]: %w", i, err)
		}
		out = append(out, normalized)
	}
	return out, nil
}

func normalizeAdvisory(raw Advisory) (Advisory, error) {
	var a Advisory
	a.ID = strings.TrimSpace(raw.ID)
	if !advisoryIDRE.MatchString(a.ID) {
		return Advisory{}, fmt.Errorf("id must be 1-64 letters, digits, dots, underscores, colons or hyphens")
	}
	a.Kind = strings.ToLower(strings.TrimSpace(raw.Kind))
	switch a.Kind {
	case AdvisoryKindCore:
		component := strings.ToLower(strings.TrimSpace(raw.Component))
		if component != "core" && component != "wordpress" {
			return Advisory{}, fmt.Errorf("core advisory component must be \"core\" or \"wordpress\"")
		}
		a.Component = AdvisoryKindCore
	case AdvisoryKindPlugin, AdvisoryKindTheme:
		component, ok := normalizeSlug(raw.Component)
		if !ok {
			return Advisory{}, fmt.Errorf("component must be a valid %s slug", a.Kind)
		}
		a.Component = component
	default:
		return Advisory{}, fmt.Errorf("kind must be one of core, plugin or theme")
	}

	a.Introduced = strings.TrimSpace(raw.Introduced)
	a.Fixed = strings.TrimSpace(raw.Fixed)
	introduced, hasIntroduced, err := normalizeAdvisoryVersion("introduced", a.Introduced)
	if err != nil {
		return Advisory{}, err
	}
	a.Introduced = introduced
	fixed, hasFixed, err := normalizeAdvisoryVersion("fixed", a.Fixed)
	if err != nil {
		return Advisory{}, err
	}
	a.Fixed = fixed
	if hasIntroduced && hasFixed {
		introducedNumbers, _ := parseVersionNumbers(a.Introduced)
		fixedNumbers, _ := parseVersionNumbers(a.Fixed)
		if compareVersionNumbers(introducedNumbers, fixedNumbers) >= 0 {
			return Advisory{}, fmt.Errorf("introduced must be less than fixed")
		}
	}

	if len(raw.AffectedVersions) > MaxAffectedVersions {
		return Advisory{}, fmt.Errorf("affected_versions must contain at most %d entries", MaxAffectedVersions)
	}
	seenAffected := map[string]bool{}
	for i, version := range raw.AffectedVersions {
		normalized, ok, err := normalizeAdvisoryVersion(fmt.Sprintf("affected_versions[%d]", i), version)
		if err != nil {
			return Advisory{}, err
		}
		if !ok {
			return Advisory{}, fmt.Errorf("affected_versions[%d] must not be empty", i)
		}
		if !seenAffected[normalized] {
			seenAffected[normalized] = true
			a.AffectedVersions = append(a.AffectedVersions, normalized)
		}
	}
	if !hasFixed && len(a.AffectedVersions) == 0 {
		return Advisory{}, fmt.Errorf("fixed or affected_versions is required so the rule is bounded")
	}

	a.Severity = strings.ToLower(strings.TrimSpace(raw.Severity))
	if a.Severity != "" && !advisorySeverities[a.Severity] {
		return Advisory{}, fmt.Errorf("severity must be one of info, low, medium, high or critical")
	}
	a.CWE = strings.ToUpper(strings.TrimSpace(raw.CWE))
	if a.CWE != "" && !advisoryCWERE.MatchString(a.CWE) {
		return Advisory{}, fmt.Errorf("cwe must look like CWE-79")
	}

	if len(raw.References) > MaxAdvisoryReferences {
		return Advisory{}, fmt.Errorf("references must contain at most %d URLs", MaxAdvisoryReferences)
	}
	seenRefs := map[string]bool{}
	for i, ref := range raw.References {
		ref = strings.TrimSpace(ref)
		if ref == "" || len(ref) > MaxAdvisoryReferencesBytes {
			return Advisory{}, fmt.Errorf("references[%d] must be a non-empty URL of at most %d bytes", i, MaxAdvisoryReferencesBytes)
		}
		u, err := url.Parse(ref)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.Opaque != "" {
			return Advisory{}, fmt.Errorf("references[%d] must be an absolute http(s) URL", i)
		}
		// Reference URLs are echoed back only as scheme, host and path:
		// userinfo, query and fragment are stripped so credentials or tokens
		// embedded in a supplied URL never appear in tool output.
		u.Scheme = strings.ToLower(u.Scheme)
		u.User = nil
		u.RawQuery = ""
		u.ForceQuery = false
		u.Fragment = ""
		u.RawFragment = ""
		canonical := u.String()
		if len(canonical) > MaxAdvisoryReferencesBytes {
			return Advisory{}, fmt.Errorf("references[%d] exceeds %d bytes after normalization", i, MaxAdvisoryReferencesBytes)
		}
		if !seenRefs[canonical] {
			seenRefs[canonical] = true
			a.References = append(a.References, canonical)
		}
	}
	return a, nil
}

func normalizeAdvisoryVersion(field, raw string) (version string, ok bool, err error) {
	version = strings.TrimSpace(raw)
	if version == "" {
		return "", false, nil
	}
	if len(version) > maxVersionBytes {
		return "", false, fmt.Errorf("%s exceeds %d bytes", field, maxVersionBytes)
	}
	if _, valid := parseVersionNumbers(version); !valid {
		return "", false, fmt.Errorf("%s must be a dotted numeric version such as 1.2.3", field)
	}
	return version, true, nil
}

func parseVersionNumbers(raw string) ([]int, bool) {
	version := strings.TrimSpace(raw)
	if version == "" || len(version) > maxVersionBytes {
		return nil, false
	}
	parts := strings.Split(version, ".")
	if len(parts) == 0 || len(parts) > maxVersionSegments {
		return nil, false
	}
	out := make([]int, 0, len(parts))
	for _, part := range parts {
		if part == "" || len(part) > maxVersionPartLen {
			return nil, false
		}
		for i := 0; i < len(part); i++ {
			if part[i] < '0' || part[i] > '9' {
				return nil, false
			}
		}
		n, err := strconv.Atoi(part)
		if err != nil {
			return nil, false
		}
		out = append(out, n)
	}
	return out, true
}

func compareVersionNumbers(a, b []int) int {
	n := len(a)
	if len(b) > n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		av, bv := 0, 0
		if i < len(a) {
			av = a[i]
		}
		if i < len(b) {
			bv = b[i]
		}
		if av < bv {
			return -1
		}
		if av > bv {
			return 1
		}
	}
	return 0
}

// analyzeAdvisories correlates validated catalog rules with passive inventory
// components. Malformed entries passed directly to the Go API are skipped and
// counted instead of being trusted.
func analyzeAdvisories(res *Result, raw []Advisory) {
	if len(raw) == 0 {
		return
	}
	limit := len(raw)
	if limit > MaxAdvisories {
		limit = MaxAdvisories
		res.SkippedAdvisories += len(raw) - limit
		res.Truncated = true
	}
	advisories := make([]Advisory, 0, limit)
	for i := 0; i < limit; i++ {
		normalized, err := normalizeAdvisory(raw[i])
		if err != nil {
			res.SkippedAdvisories++
			continue
		}
		advisories = append(advisories, normalized)
	}
	if len(advisories) == 0 {
		return
	}

	plugins := make(map[string]Component, len(res.Plugins))
	for _, component := range res.Plugins {
		plugins[component.Slug] = component
	}
	themes := make(map[string]Component, len(res.Themes))
	for _, component := range res.Themes {
		themes[component.Slug] = component
	}
	var generatorVersions []VersionCandidate
	for _, candidate := range res.VersionCandidates {
		if candidate.Source == SourceHTMLGenerator {
			generatorVersions = append(generatorVersions, candidate)
		}
	}

	appendResult := func(match AdvisoryMatch) {
		if len(res.AdvisoryMatches) >= maxAdvisoryMatches {
			res.AdvisoryMatchesTruncated = true
			res.Truncated = true
			return
		}
		res.AdvisoryMatches = append(res.AdvisoryMatches, match)
	}

	for _, advisory := range advisories {
		var components []Component
		switch advisory.Kind {
		case AdvisoryKindCore:
			if !res.WordPressObserved && len(generatorVersions) == 0 {
				continue
			}
			if len(generatorVersions) == 0 {
				res.AdvisoryNotEvaluated++
				appendResult(notEvaluatedAdvisory(advisory, AdvisoryKindCore, "", "", ""))
				continue
			}
			for _, candidate := range generatorVersions {
				match := evaluateAdvisory(advisory, AdvisoryKindCore, candidate.Version, candidate.Source, "")
				if match.Status == AdvisoryNotEvaluated {
					res.AdvisoryNotEvaluated++
				} else {
					res.AdvisoryChecks++
				}
				if match.Status == AdvisoryPotentiallyAffected || match.Status == AdvisoryNotEvaluated {
					appendResult(match)
				}
			}
			continue
		case AdvisoryKindPlugin:
			component, ok := plugins[advisory.Component]
			if !ok {
				continue
			}
			components = append(components, component)
		case AdvisoryKindTheme:
			component, ok := themes[advisory.Component]
			if !ok {
				continue
			}
			components = append(components, component)
		}
		for _, component := range components {
			match := evaluateAdvisory(advisory, advisory.Kind, component.Version, component.VersionSource, component.Status)
			if match.Status == AdvisoryNotEvaluated {
				res.AdvisoryNotEvaluated++
			} else {
				res.AdvisoryChecks++
			}
			if match.Status == AdvisoryPotentiallyAffected || match.Status == AdvisoryNotEvaluated {
				appendResult(match)
			}
		}
	}
	sort.SliceStable(res.AdvisoryMatches, func(i, j int) bool {
		a, b := res.AdvisoryMatches[i], res.AdvisoryMatches[j]
		if a.AdvisoryID != b.AdvisoryID {
			return a.AdvisoryID < b.AdvisoryID
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.Component != b.Component {
			return a.Component < b.Component
		}
		if a.ObservedVersion != b.ObservedVersion {
			return a.ObservedVersion < b.ObservedVersion
		}
		return a.Status < b.Status
	})
}

func evaluateAdvisory(advisory Advisory, kind, version, versionSource, componentStatus string) AdvisoryMatch {
	match := AdvisoryMatch{
		AdvisoryID:      advisory.ID,
		Component:       advisory.Component,
		Kind:            kind,
		ObservedVersion: strings.TrimSpace(version),
		VersionSource:   versionSource,
		ComponentStatus: componentStatus,
		Confidence:      ConfidenceLow,
		Severity:        advisory.Severity,
		CWE:             advisory.CWE,
		References:      append([]string(nil), advisory.References...),
	}
	if match.ObservedVersion == "" {
		match.Status = AdvisoryNotEvaluated
		match.Reason = AdvisoryReasonVersionMissing
		return match
	}
	observed, ok := parseVersionNumbers(match.ObservedVersion)
	if !ok {
		match.Status = AdvisoryNotEvaluated
		match.Reason = AdvisoryReasonVersionNotNumeric
		return match
	}
	if len(advisory.AffectedVersions) > 0 {
		for _, affectedRaw := range advisory.AffectedVersions {
			affected, ok := parseVersionNumbers(affectedRaw)
			if ok && compareVersionNumbers(observed, affected) == 0 {
				match.Status = AdvisoryPotentiallyAffected
				match.MatchedRange = "affected_versions"
				return match
			}
		}
	}
	if advisory.Fixed != "" {
		fixed, okFixed := parseVersionNumbers(advisory.Fixed)
		if okFixed {
			lowerOK := true
			if advisory.Introduced != "" {
				introduced, okIntroduced := parseVersionNumbers(advisory.Introduced)
				lowerOK = okIntroduced && compareVersionNumbers(observed, introduced) >= 0
			}
			if lowerOK && compareVersionNumbers(observed, fixed) < 0 {
				match.Status = AdvisoryPotentiallyAffected
				if advisory.Introduced != "" {
					match.MatchedRange = ">=" + advisory.Introduced + ",<" + advisory.Fixed
				} else {
					match.MatchedRange = "<" + advisory.Fixed
				}
				return match
			}
		}
	}
	// Evaluated but outside every declared range: no result is emitted.
	match.Status = "not_in_range"
	return match
}

func notEvaluatedAdvisory(advisory Advisory, kind, versionSource, componentStatus, reason string) AdvisoryMatch {
	if reason == "" {
		reason = AdvisoryReasonVersionMissing
	}
	return AdvisoryMatch{
		AdvisoryID:      advisory.ID,
		Component:       advisory.Component,
		Kind:            kind,
		VersionSource:   versionSource,
		ComponentStatus: componentStatus,
		Status:          AdvisoryNotEvaluated,
		Reason:          reason,
		Confidence:      ConfidenceLow,
		Severity:        advisory.Severity,
		CWE:             advisory.CWE,
		References:      append([]string(nil), advisory.References...),
	}
}
