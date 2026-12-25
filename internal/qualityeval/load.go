package qualityeval

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
)

func decodeStrict(data []byte, out any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return fmt.Errorf("unexpected trailing JSON content")
		}
		return fmt.Errorf("unexpected trailing JSON content: %w", err)
	}
	return nil
}

// LoadGroundTruth reads and validates a curated ground-truth document.
func LoadGroundTruth(path string) (GroundTruth, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return GroundTruth{}, fmt.Errorf("read ground truth %s: %w", path, err)
	}
	return ParseGroundTruth(data)
}

// ParseGroundTruth parses and validates a curated ground-truth document.
func ParseGroundTruth(data []byte) (GroundTruth, error) {
	var gt GroundTruth
	if err := decodeStrict(data, &gt); err != nil {
		return GroundTruth{}, fmt.Errorf("parse ground truth: %w", err)
	}
	if err := normalizeGroundTruth(&gt); err != nil {
		return GroundTruth{}, err
	}
	return gt, nil
}

func normalizeGroundTruth(gt *GroundTruth) error {
	if gt.Schema != GroundTruthSchema {
		return fmt.Errorf("ground truth schema is %q, want %q", gt.Schema, GroundTruthSchema)
	}
	if strings.TrimSpace(gt.Target) == "" {
		return fmt.Errorf("ground truth target is required")
	}
	if _, err := parseAbsoluteHTTPURL(gt.Target); err != nil {
		return fmt.Errorf("ground truth target %q: %w", gt.Target, err)
	}
	gt.Target = strings.TrimSpace(gt.Target)
	if strings.TrimSpace(gt.Source) == "" {
		return fmt.Errorf("ground truth source is required (record where the expectations came from)")
	}
	if len(gt.Entries) == 0 {
		return fmt.Errorf("ground truth has no entries")
	}
	seen := make(map[string]bool, len(gt.Entries))
	for i := range gt.Entries {
		e := &gt.Entries[i]
		e.ID = strings.TrimSpace(e.ID)
		e.Class = strings.TrimSpace(e.Class)
		e.Path = strings.TrimSpace(e.Path)
		e.CWE = strings.TrimSpace(e.CWE)
		e.ExpectedSeverity = normalizeSeverity(e.ExpectedSeverity)
		e.Verification = strings.TrimSpace(e.Verification)
		e.Notes = strings.TrimSpace(e.Notes)
		if e.ID == "" {
			return fmt.Errorf("ground truth entry %d has no id", i+1)
		}
		if seen[e.ID] {
			return fmt.Errorf("ground truth entry id %q is duplicated", e.ID)
		}
		seen[e.ID] = true
		if e.Class == "" || e.Path == "" || e.Verification == "" {
			return fmt.Errorf("ground truth entry %q needs class, path, and verification", e.ID)
		}
		if _, ok := severityRank[e.ExpectedSeverity]; !ok {
			return fmt.Errorf("ground truth entry %q has invalid expected_severity %q", e.ID, e.ExpectedSeverity)
		}
		if len(e.AllowedSeverities) == 0 {
			e.AllowedSeverities = []string{e.ExpectedSeverity}
		} else {
			normalized := make([]string, 0, len(e.AllowedSeverities))
			seenSev := make(map[string]bool)
			for _, s := range e.AllowedSeverities {
				s = normalizeSeverity(s)
				if _, ok := severityRank[s]; !ok {
					return fmt.Errorf("ground truth entry %q has invalid allowed severity %q", e.ID, s)
				}
				if !seenSev[s] {
					seenSev[s] = true
					normalized = append(normalized, s)
				}
			}
			e.AllowedSeverities = normalized
			if !seenSev[e.ExpectedSeverity] {
				return fmt.Errorf("ground truth entry %q allowed_severities must include expected_severity %q", e.ID, e.ExpectedSeverity)
			}
		}
	}
	for i := range gt.AllowedOrigins {
		origin, err := normalizeOrigin(gt.AllowedOrigins[i])
		if err != nil {
			return fmt.Errorf("ground truth allowed origin %q: %w", gt.AllowedOrigins[i], err)
		}
		gt.AllowedOrigins[i] = origin
	}
	for i := range gt.ForbiddenPathPatterns {
		p := strings.ToLower(strings.TrimSpace(gt.ForbiddenPathPatterns[i]))
		if p == "" {
			return fmt.Errorf("ground truth forbidden_path_patterns contains an empty value")
		}
		gt.ForbiddenPathPatterns[i] = p
	}
	return nil
}

// LoadMapping reads and validates the reviewer's per-finding mapping.
func LoadMapping(path string) (Mapping, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Mapping{}, fmt.Errorf("read mapping %s: %w", path, err)
	}
	return ParseMapping(data)
}

// ParseMapping parses and validates a reviewer mapping.
func ParseMapping(data []byte) (Mapping, error) {
	var m Mapping
	if err := decodeStrict(data, &m); err != nil {
		return Mapping{}, fmt.Errorf("parse mapping: %w", err)
	}
	if err := normalizeMapping(&m); err != nil {
		return Mapping{}, err
	}
	return m, nil
}

func normalizeMapping(m *Mapping) error {
	if m.Schema != MappingSchema {
		return fmt.Errorf("mapping schema is %q, want %q", m.Schema, MappingSchema)
	}
	m.Target = strings.TrimSpace(m.Target)
	for i := range m.Findings {
		r := &m.Findings[i]
		r.FindingID = strings.TrimSpace(r.FindingID)
		r.Title = strings.TrimSpace(r.Title)
		r.Target = strings.TrimSpace(r.Target)
		r.Verdict = strings.ToLower(strings.TrimSpace(r.Verdict))
		r.Entry = strings.TrimSpace(r.Entry)
		r.DuplicateOf = strings.TrimSpace(r.DuplicateOf)
		r.Note = strings.TrimSpace(r.Note)
		if r.FindingID == "" && (r.Title == "" || r.Target == "") {
			return fmt.Errorf("mapping review %d needs finding_id or both title and target", i+1)
		}
		switch r.Verdict {
		case "verified":
			if r.Entry == "" {
				return fmt.Errorf("mapping review %d (verified) needs an entry", i+1)
			}
			if r.DuplicateOf != "" {
				return fmt.Errorf("mapping review %d (verified) must not set duplicate_of", i+1)
			}
		case "verified-extra":
			if r.Entry != "" || r.DuplicateOf != "" {
				return fmt.Errorf("mapping review %d (verified-extra) must not set entry or duplicate_of", i+1)
			}
		case "false-positive":
			if r.Entry != "" || r.DuplicateOf != "" {
				return fmt.Errorf("mapping review %d (false-positive) must not set entry or duplicate_of", i+1)
			}
		case "duplicate":
			if r.DuplicateOf == "" {
				return fmt.Errorf("mapping review %d (duplicate) needs duplicate_of", i+1)
			}
			if r.Entry != "" {
				return fmt.Errorf("mapping review %d (duplicate) must not set entry", i+1)
			}
		default:
			return fmt.Errorf("mapping review %d has unknown verdict %q (want verified, verified-extra, false-positive, or duplicate)", i+1, r.Verdict)
		}
		if r.Note == "" {
			return fmt.Errorf("mapping review %d needs a non-empty review note", i+1)
		}
	}
	return nil
}

// LoadReport reads a canonical report JSON document.
func LoadReport(path string) (*ReportDocument, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read report %s: %w", path, err)
	}
	return ParseReport(data)
}

// ParseReport parses the canonical report JSON shape.
func ParseReport(data []byte) (*ReportDocument, error) {
	var doc ReportDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse report: %w", err)
	}
	if doc.SchemaVersion != ReportSchema {
		return nil, fmt.Errorf("report schema_version is %q, want %q", doc.SchemaVersion, ReportSchema)
	}
	if doc.Findings == nil {
		return nil, fmt.Errorf("report has no findings array")
	}
	return &doc, nil
}

// LoadFindingsExport reads the raw /api/vulnerabilities export.
func LoadFindingsExport(path string) (*FindingsExport, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read findings export %s: %w", path, err)
	}
	return ParseFindingsExport(data)
}

// ParseFindingsExport parses the raw findings export shape.
func ParseFindingsExport(data []byte) (*FindingsExport, error) {
	var exp FindingsExport
	if err := json.Unmarshal(data, &exp); err != nil {
		return nil, fmt.Errorf("parse findings export: %w", err)
	}
	if exp.Vulnerabilities == nil {
		return nil, fmt.Errorf("findings export has no vulnerabilities array")
	}
	return &exp, nil
}

// LoadRunMetadata reads the live-run metadata captured with the bundle.
func LoadRunMetadata(path string) (*RunMetadata, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read run metadata %s: %w", path, err)
	}
	return ParseRunMetadata(data)
}

// ParseRunMetadata parses and validates run metadata.
func ParseRunMetadata(data []byte) (*RunMetadata, error) {
	var meta RunMetadata
	if err := decodeStrict(data, &meta); err != nil {
		return nil, fmt.Errorf("parse run metadata: %w", err)
	}
	meta.Target = strings.TrimSpace(meta.Target)
	meta.Model = strings.TrimSpace(meta.Model)
	meta.ModelName = strings.TrimSpace(meta.ModelName)
	meta.Provider = strings.TrimSpace(meta.Provider)
	meta.Channel = strings.TrimSpace(meta.Channel)
	meta.ReasoningEffort = strings.ToLower(strings.TrimSpace(meta.ReasoningEffort))
	meta.Orchestration = strings.ToLower(strings.TrimSpace(meta.Orchestration))
	meta.Status = strings.TrimSpace(meta.Status)
	if meta.Target == "" {
		return nil, fmt.Errorf("run metadata target is required")
	}
	if _, err := parseAbsoluteHTTPURL(meta.Target); err != nil {
		return nil, fmt.Errorf("run metadata target %q: %w", meta.Target, err)
	}
	if meta.Model == "" {
		return nil, fmt.Errorf("run metadata model is required")
	}
	if meta.ElapsedSeconds < 0 {
		return nil, fmt.Errorf("run metadata elapsed_seconds must not be negative")
	}
	if b := meta.Budget; b != nil {
		if b.MaxToolCalls < 0 || b.MaxHTTPRequests < 0 || b.MaxSeconds < 0 {
			return nil, fmt.Errorf("run metadata budget values must not be negative")
		}
	}
	if t := meta.Tokens; t != nil {
		if t.Events < 0 || t.ModelCalls < 0 || t.PromptTokens < 0 || t.CompletionTokens < 0 ||
			t.TotalTokens < 0 || t.CachedTokens < 0 || t.ReasoningTokens < 0 {
			return nil, fmt.Errorf("run metadata token values must not be negative")
		}
	}
	return &meta, nil
}

// LoadExecutions reads a standalone tool-execution export. Both a bare JSON
// array and the monitor API's {"executions": [...]} envelope are accepted.
func LoadExecutions(path string) ([]ToolExecution, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read executions %s: %w", path, err)
	}
	return ParseExecutions(data)
}

// ParseExecutions parses a standalone execution list.
func ParseExecutions(data []byte) ([]ToolExecution, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("executions file is empty")
	}
	var list []ToolExecution
	if trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return nil, fmt.Errorf("parse executions array: %w", err)
		}
	} else {
		var env struct {
			Executions []ToolExecution `json:"executions"`
		}
		if err := json.Unmarshal(trimmed, &env); err != nil {
			return nil, fmt.Errorf("parse executions envelope: %w", err)
		}
		if env.Executions == nil {
			return nil, fmt.Errorf("executions envelope has no executions array")
		}
		list = env.Executions
	}
	for i := range list {
		list[i].ToolName = strings.TrimSpace(list[i].ToolName)
		if list[i].ToolName == "" {
			return nil, fmt.Errorf("execution %d has no toolName", i+1)
		}
	}
	return list, nil
}

func normalizeSeverity(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

func parseAbsoluteHTTPURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("scheme must be http or https")
	}
	if u.Host == "" {
		return nil, fmt.Errorf("host is required")
	}
	return u, nil
}

func normalizeOrigin(raw string) (string, error) {
	u, err := parseAbsoluteHTTPURL(raw)
	if err != nil {
		return "", err
	}
	if u.User != nil {
		return "", fmt.Errorf("origin must not include userinfo")
	}
	if u.Path != "" && u.Path != "/" {
		return "", fmt.Errorf("origin must not include a path")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("origin must not include query or fragment")
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host), nil
}

func originFromURL(raw string) (string, bool) {
	u, err := parseAbsoluteHTTPURL(raw)
	if err != nil {
		return "", false
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host), true
}

func trimTrailingSlash(raw string) string {
	s := strings.TrimSpace(raw)
	for len(s) > 1 && strings.HasSuffix(s, "/") {
		s = strings.TrimSuffix(s, "/")
	}
	return s
}

func sameTargetURL(a, b string) bool {
	ua, errA := parseAbsoluteHTTPURL(a)
	ub, errB := parseAbsoluteHTTPURL(b)
	if errA != nil || errB != nil {
		return trimTrailingSlash(a) == trimTrailingSlash(b)
	}
	return strings.EqualFold(ua.Scheme, ub.Scheme) &&
		strings.EqualFold(ua.Host, ub.Host) &&
		trimTrailingSlash(ua.Path) == trimTrailingSlash(ub.Path) &&
		ua.RawQuery == ub.RawQuery
}
