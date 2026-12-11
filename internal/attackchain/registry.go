package attackchain

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// Operator chain templates.
//
// The shipped templates are a small, reviewed set compiled into the binary. A
// deployment may also have its own templates — most importantly ones forged
// from an advisory and approved by a human (see internal/forge). Those are
// plain JSON files on disk, in the same schema as the built-ins, and are
// installed into this registry at start-up so FindTemplate, MatchTemplates and
// the API list see them exactly like a shipped template. Nothing here trusts a
// file it did not validate: LoadTemplatesDir rejects any template that does not
// satisfy ValidateTemplate, collides with a shipped id, or duplicates another.

var (
	extraMu        sync.RWMutex
	extraTemplates []ChainTemplate
)

// SetExtraTemplates installs operator-supplied templates that lookups consult
// alongside the shipped set. Passing nil clears them. The slice is defensively
// copied, so a caller may reuse its memory.
func SetExtraTemplates(ts []ChainTemplate) {
	cp := make([]ChainTemplate, len(ts))
	for i := range ts {
		cp[i] = ts[i].clone()
	}
	extraMu.Lock()
	extraTemplates = cp
	extraMu.Unlock()
}

// ExtraTemplates returns a copy of the installed operator templates.
func ExtraTemplates() []ChainTemplate {
	extraMu.RLock()
	defer extraMu.RUnlock()
	out := make([]ChainTemplate, len(extraTemplates))
	for i := range extraTemplates {
		out[i] = extraTemplates[i].clone()
	}
	return out
}

// AllTemplates returns the shipped templates followed by any operator
// templates. It is the set every lookup and listing should use.
func AllTemplates() []ChainTemplate {
	out := BuiltinTemplates()
	return append(out, ExtraTemplates()...)
}

// FindBuiltinTemplate returns the shipped template with the given ID
// (case-insensitive), ignoring operator templates.
func FindBuiltinTemplate(id string) (ChainTemplate, bool) {
	want := strings.ToLower(strings.TrimSpace(id))
	for _, t := range builtinTemplates {
		if strings.ToLower(t.ID) == want {
			return t.clone(), true
		}
	}
	return ChainTemplate{}, false
}

// LoadTemplatesDir reads every *.json chain template from dir and returns them
// sorted by id. An empty dir, or one that does not exist yet, returns no
// templates and no error. Any file that fails to parse, does not validate,
// collides with a shipped template or duplicates another operator template is a
// hard error naming the file, so a malformed operator template is surfaced
// rather than silently dropped.
func LoadTemplatesDir(dir string) ([]ChainTemplate, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return nil, nil
	}
	// A directory that does not exist yet is not an error: it matches tools_dir
	// and lets `attack_chain.templates_dir` be configured before the first
	// `kestrel forge approve` creates it.
	if _, err := os.Stat(dir); os.IsNotExist(err) {
		return nil, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read chain template directory: %w", err)
	}

	var out []ChainTemplate
	seen := make(map[string]string)
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".json") {
			continue
		}
		path := filepath.Join(dir, e.Name())
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return nil, fmt.Errorf("read %s: %w", path, readErr)
		}
		var t ChainTemplate
		if unmarshalErr := json.Unmarshal(data, &t); unmarshalErr != nil {
			return nil, fmt.Errorf("parse %s: %w", path, unmarshalErr)
		}
		if issues := ValidateTemplate(t); len(issues) > 0 {
			return nil, fmt.Errorf("invalid chain template %s: %s", path, strings.Join(issues, "; "))
		}
		key := strings.ToLower(t.ID)
		if _, clash := FindBuiltinTemplate(t.ID); clash {
			return nil, fmt.Errorf("chain template %s uses id %q, which collides with a shipped template", path, t.ID)
		}
		if prev, dup := seen[key]; dup {
			return nil, fmt.Errorf("chain template id %q appears in both %s and %s", t.ID, prev, path)
		}
		seen[key] = path
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// isKebabID reports whether id is a lower-case kebab-case identifier.
func isKebabID(id string) bool {
	if len(id) < 2 || len(id) > 64 {
		return false
	}
	if id[0] == '-' || id[len(id)-1] == '-' {
		return false
	}
	for _, r := range id {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
			return false
		}
	}
	return true
}

// ValidateTemplate reports every problem that makes a template unusable. An
// empty result means the template is well-formed. It is the single gate both
// the loader and a forged draft pass through, so a template that would not run
// can never be installed or listed.
func ValidateTemplate(t ChainTemplate) []string {
	var issues []string

	if id := strings.TrimSpace(t.ID); id == "" {
		issues = append(issues, "id is required")
	} else if !isKebabID(id) {
		issues = append(issues, "id must be lower-case kebab-case (letters, digits and hyphens)")
	}
	if strings.TrimSpace(t.Name) == "" {
		issues = append(issues, "name is required")
	}
	if len(t.Match.Types) == 0 && len(t.Match.TitleContains) == 0 {
		issues = append(issues, "match must name at least one type or title needle")
	}
	if len(t.Steps) < 3 {
		issues = append(issues, "at least three steps are required")
		return issues
	}
	if t.Steps[0].Type != StepTypeTarget {
		issues = append(issues, `the first step must be of type "target"`)
	}

	validType := map[string]bool{StepTypeTarget: true, StepTypeTool: true, StepTypeVulnerability: true, StepTypeExploit: true}
	validEdge := map[string]bool{"": true, EdgeLeadsTo: true, EdgeExploits: true, EdgeEnables: true, EdgeDependsOn: true}
	seen := make(map[string]bool)
	verified := false
	for i, s := range t.Steps {
		label := strings.TrimSpace(s.ID)
		if label == "" {
			label = fmt.Sprintf("#%d", i+1)
		}
		if sid := strings.TrimSpace(s.ID); sid == "" {
			issues = append(issues, fmt.Sprintf("step %s: id is required", label))
		} else if seen[sid] {
			issues = append(issues, fmt.Sprintf("step %s: duplicate step id", label))
		} else {
			seen[sid] = true
		}
		if !validType[s.Type] {
			issues = append(issues, fmt.Sprintf("step %s: unknown type %q (want target|tool|vulnerability|exploit)", label, s.Type))
		}
		if !validEdge[s.EdgeType] {
			issues = append(issues, fmt.Sprintf("step %s: unknown edge_type %q (want leads_to|exploits|enables|depends_on)", label, s.EdgeType))
		}
		if s.RiskScore < 0 || s.RiskScore > 100 {
			issues = append(issues, fmt.Sprintf("step %s: risk_score must be between 0 and 100", label))
		}
		if s.Weight < 0 || s.Weight > 10 {
			issues = append(issues, fmt.Sprintf("step %s: weight must be between 0 and 10", label))
		}
		if s.Verified {
			verified = true
		}
	}
	if !verified {
		issues = append(issues, "at least one step must be a non-LLM verification checkpoint (verified: true)")
	}
	return issues
}
