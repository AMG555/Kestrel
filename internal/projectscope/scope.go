// Package projectscope parses the projects.scope_json document shared by
// discovery, scope enforcement, prompts and coverage reporting. It accepts the
// canonical project fields (targets, domains, exclude, notes) and the scope-file
// style aliases (in_scope, out_of_scope), so pasting a scope document does not
// silently produce an empty allowlist.
package projectscope

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// ErrEmpty reports an absent scope document.
var ErrEmpty = errors.New("scope document is empty")

// RuleList accepts either an array of target strings or a scope-file style
// object with targets/domains/urls/cidrs arrays.
type RuleList []string

// UnmarshalJSON implements json.Unmarshaler.
func (r *RuleList) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if bytes.Equal(trimmed, []byte("null")) {
		*r = nil
		return nil
	}
	if len(trimmed) > 0 && trimmed[0] == '[' {
		var items []string
		if err := json.Unmarshal(trimmed, &items); err != nil {
			return fmt.Errorf("scope rules must be an array of strings: %w", err)
		}
		*r = items
		return nil
	}
	if len(trimmed) > 0 && trimmed[0] == '{' {
		var group struct {
			Targets []string `json:"targets"`
			Domains []string `json:"domains"`
			URLs    []string `json:"urls"`
			CIDRs   []string `json:"cidrs"`
		}
		if err := json.Unmarshal(trimmed, &group); err != nil {
			return fmt.Errorf("scope rule object is invalid: %w", err)
		}
		out := make([]string, 0, len(group.Targets)+len(group.Domains)+len(group.URLs)+len(group.CIDRs))
		out = append(out, group.Targets...)
		out = append(out, group.CIDRs...)
		out = append(out, group.Domains...)
		out = append(out, group.URLs...)
		*r = out
		return nil
	}
	return errors.New("scope rules must be an array of strings or a {targets,domains,urls,cidrs} object")
}

// Document is the normalized shape of a project scope_json document.
type Document struct {
	Targets    []string `json:"targets"`
	Domains    []string `json:"domains"`
	Exclude    []string `json:"exclude"`
	Notes      string   `json:"notes"`
	InScope    RuleList `json:"in_scope"`
	OutOfScope RuleList `json:"out_of_scope"`
}

// Parse decodes one project scope document.
func Parse(raw string) (*Document, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, ErrEmpty
	}
	var doc Document
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		return nil, err
	}
	return &doc, nil
}

// TargetRules returns every allow entry from canonical and alias fields.
func (d *Document) TargetRules() []string {
	if d == nil {
		return nil
	}
	out := make([]string, 0, len(d.Targets)+len(d.Domains)+len(d.InScope))
	out = append(out, d.Targets...)
	out = append(out, d.Domains...)
	out = append(out, d.InScope...)
	return out
}

// ExcludeRules returns every exclusion from canonical and alias fields.
func (d *Document) ExcludeRules() []string {
	if d == nil {
		return nil
	}
	out := make([]string, 0, len(d.Exclude)+len(d.OutOfScope))
	out = append(out, d.Exclude...)
	out = append(out, d.OutOfScope...)
	return out
}
