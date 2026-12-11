package attackchain

import (
	"fmt"
	"sort"
	"strings"
)

// Chain templates are declarative DAG presets for common vulnerability classes.
//
// The LLM chain builder is powerful but non-deterministic: given the same
// finding it may draw a different graph each run, and when no model is
// reachable it draws nothing at all. A template encodes the *shape* of a
// disciplined chain for a class of finding — detect, prove, report — as a fixed,
// reviewed sequence of steps and edges. It is the "fingerprint → detect → verify
// → report" pattern made concrete: reproducibility for CI, a starting graph for a
// human, and a deterministic fallback when generation is unavailable.
//
// Templates carry no exploits and no target-specific detail; they are structure
// only. A step marked Verified records where a non-LLM oracle checkpoint belongs.

// ChainStepTypes mirror the node vocabulary used by the database and builder.
const (
	StepTypeTarget        = "target"
	StepTypeTool          = "tool"
	StepTypeVulnerability = "vulnerability"
	StepTypeExploit       = "exploit"
)

// ChainEdgeTypes mirror the edge vocabulary.
const (
	EdgeLeadsTo   = "leads_to"
	EdgeExploits  = "exploits"
	EdgeEnables   = "enables"
	EdgeDependsOn = "depends_on"
)

// ChainTemplateStep is one node (and the edge that reaches it) in a template.
type ChainTemplateStep struct {
	// ID is a stable, template-local identifier used to build deterministic node IDs.
	ID string `json:"id"`
	// Type is one of target|tool|vulnerability|exploit.
	Type string `json:"type"`
	// Label is the human-readable node label.
	Label string `json:"label"`
	// RiskScore is the node's risk contribution (0-100).
	RiskScore int `json:"risk_score,omitempty"`
	// Verified marks the step as a non-LLM verification checkpoint.
	Verified bool `json:"verified,omitempty"`
	// EdgeType is the edge from the previous step (default leads_to).
	EdgeType string `json:"edge_type,omitempty"`
	// Weight is the edge weight from the previous step (0-10, default 5).
	Weight int `json:"weight,omitempty"`
}

// ChainTemplateMatch selects which findings a template applies to. A template
// matches when any needle is a case-insensitive substring of the finding type or
// title. An empty match block matches nothing (templates are opt-in, never a
// catch-all).
type ChainTemplateMatch struct {
	Types         []string `json:"types,omitempty"`
	TitleContains []string `json:"title_contains,omitempty"`
}

// ChainTemplate is a named, reusable chain preset.
type ChainTemplate struct {
	ID          string              `json:"id"`
	Name        string              `json:"name"`
	Description string              `json:"description"`
	Match       ChainTemplateMatch  `json:"match"`
	Steps       []ChainTemplateStep `json:"steps"`
}

// builtinTemplates is the shipped, reviewed set. Kept small and explicit; a
// deployment can surface more through the same schema.
var builtinTemplates = []ChainTemplate{
	{
		ID:          "sql-injection",
		Name:        "SQL Injection",
		Description: "Detect a parameterised-query gap, confirm data exposure, and record a verified finding.",
		Match:       ChainTemplateMatch{Types: []string{"sql", "sqli", "cwe-89"}, TitleContains: []string{"sql injection"}},
		Steps: []ChainTemplateStep{
			{ID: "target", Type: StepTypeTarget, Label: "Engagement target", RiskScore: 10},
			{ID: "detect", Type: StepTypeTool, Label: "Detect: SQL injection probe (parameter fuzzing)", RiskScore: 20, Weight: 8},
			{ID: "finding", Type: StepTypeVulnerability, Label: "Suspected SQL injection", RiskScore: 80, EdgeType: EdgeLeadsTo, Weight: 7},
			{ID: "verify", Type: StepTypeExploit, Label: "Verify: differential response proves query injection", Verified: true, RiskScore: 70, EdgeType: EdgeExploits, Weight: 9},
			{ID: "report", Type: StepTypeVulnerability, Label: "Confirmed SQL injection (reported)", RiskScore: 85, EdgeType: EdgeEnables, Weight: 6},
		},
	},
	{
		ID:          "cross-site-scripting",
		Name:        "Cross-Site Scripting",
		Description: "Detect reflected/stored script injection, confirm execution, and record a verified finding.",
		Match:       ChainTemplateMatch{Types: []string{"xss", "cwe-79", "cross-site scripting"}, TitleContains: []string{"cross-site scripting", "xss"}},
		Steps: []ChainTemplateStep{
			{ID: "target", Type: StepTypeTarget, Label: "Engagement target", RiskScore: 10},
			{ID: "detect", Type: StepTypeTool, Label: "Detect: script-payload reflection probe", RiskScore: 20, Weight: 8},
			{ID: "finding", Type: StepTypeVulnerability, Label: "Suspected cross-site scripting", RiskScore: 60, EdgeType: EdgeLeadsTo, Weight: 7},
			{ID: "verify", Type: StepTypeExploit, Label: "Verify: payload reflected unescaped in HTML context", Verified: true, RiskScore: 60, EdgeType: EdgeExploits, Weight: 8},
			{ID: "report", Type: StepTypeVulnerability, Label: "Confirmed cross-site scripting (reported)", RiskScore: 65, EdgeType: EdgeEnables, Weight: 6},
		},
	},
	{
		ID:          "ssrf",
		Name:        "Server-Side Request Forgery",
		Description: "Detect a URL parameter the server fetches, confirm it reaches an internal endpoint, and record a verified finding.",
		Match:       ChainTemplateMatch{Types: []string{"ssrf", "cwe-918", "server-side request forgery"}, TitleContains: []string{"ssrf", "server-side request forgery"}},
		Steps: []ChainTemplateStep{
			{ID: "target", Type: StepTypeTarget, Label: "Engagement target", RiskScore: 10},
			{ID: "detect", Type: StepTypeTool, Label: "Detect: outbound URL parameter probe", RiskScore: 25, Weight: 8},
			{ID: "finding", Type: StepTypeVulnerability, Label: "Suspected server-side request forgery", RiskScore: 70, EdgeType: EdgeLeadsTo, Weight: 7},
			{ID: "verify", Type: StepTypeExploit, Label: "Verify: callback received from target (out-of-band)", Verified: true, RiskScore: 75, EdgeType: EdgeExploits, Weight: 9},
			{ID: "report", Type: StepTypeVulnerability, Label: "Confirmed server-side request forgery (reported)", RiskScore: 80, EdgeType: EdgeEnables, Weight: 6},
		},
	},
	{
		ID:          "access-control",
		Name:        "Broken Access Control",
		Description: "Detect a missing authorization check, confirm cross-principal access, and record a verified finding.",
		Match:       ChainTemplateMatch{Types: []string{"idor", "access control", "cwe-639", "cwe-284", "authorization"}, TitleContains: []string{"idor", "access control", "authorization", "privilege"}},
		Steps: []ChainTemplateStep{
			{ID: "target", Type: StepTypeTarget, Label: "Engagement target", RiskScore: 10},
			{ID: "detect", Type: StepTypeTool, Label: "Detect: object-reference / role probing", RiskScore: 20, Weight: 8},
			{ID: "finding", Type: StepTypeVulnerability, Label: "Suspected broken access control", RiskScore: 70, EdgeType: EdgeLeadsTo, Weight: 7},
			{ID: "verify", Type: StepTypeExploit, Label: "Verify: second principal reads the same object", Verified: true, RiskScore: 70, EdgeType: EdgeExploits, Weight: 8},
			{ID: "report", Type: StepTypeVulnerability, Label: "Confirmed broken access control (reported)", RiskScore: 78, EdgeType: EdgeEnables, Weight: 6},
		},
	},
	{
		ID:          "remote-code-execution",
		Name:        "Remote Code Execution",
		Description: "Detect an injection sink reaching a shell/eval, confirm command output, and record a verified finding.",
		Match:       ChainTemplateMatch{Types: []string{"rce", "command injection", "cwe-78", "cwe-94", "code execution"}, TitleContains: []string{"remote code execution", "command injection", "code execution"}},
		Steps: []ChainTemplateStep{
			{ID: "target", Type: StepTypeTarget, Label: "Engagement target", RiskScore: 10},
			{ID: "detect", Type: StepTypeTool, Label: "Detect: injection-sink probe", RiskScore: 30, Weight: 8},
			{ID: "finding", Type: StepTypeVulnerability, Label: "Suspected remote code execution", RiskScore: 90, EdgeType: EdgeLeadsTo, Weight: 8},
			{ID: "verify", Type: StepTypeExploit, Label: "Verify: benign command output observed", Verified: true, RiskScore: 95, EdgeType: EdgeExploits, Weight: 9},
			{ID: "report", Type: StepTypeVulnerability, Label: "Confirmed remote code execution (reported)", RiskScore: 95, EdgeType: EdgeEnables, Weight: 7},
		},
	},
	{
		ID:          "authentication-bypass",
		Name:        "Authentication Bypass",
		Description: "Detect a weak or bypassable authentication check, confirm access without valid credentials, and record a verified finding.",
		Match:       ChainTemplateMatch{Types: []string{"auth bypass", "authentication", "cwe-287", "cwe-306"}, TitleContains: []string{"authentication bypass", "auth bypass", "broken authentication"}},
		Steps: []ChainTemplateStep{
			{ID: "target", Type: StepTypeTarget, Label: "Engagement target", RiskScore: 10},
			{ID: "detect", Type: StepTypeTool, Label: "Detect: authentication-flow probing", RiskScore: 20, Weight: 8},
			{ID: "finding", Type: StepTypeVulnerability, Label: "Suspected authentication bypass", RiskScore: 80, EdgeType: EdgeLeadsTo, Weight: 7},
			{ID: "verify", Type: StepTypeExploit, Label: "Verify: protected resource reached unauthenticated", Verified: true, RiskScore: 85, EdgeType: EdgeExploits, Weight: 9},
			{ID: "report", Type: StepTypeVulnerability, Label: "Confirmed authentication bypass (reported)", RiskScore: 88, EdgeType: EdgeEnables, Weight: 6},
		},
	},
}

// BuiltinTemplates returns a copy of the shipped templates.
func BuiltinTemplates() []ChainTemplate {
	out := make([]ChainTemplate, len(builtinTemplates))
	for i, t := range builtinTemplates {
		out[i] = t.clone()
	}
	return out
}

func (t ChainTemplate) clone() ChainTemplate {
	cp := t
	cp.Match.Types = append([]string(nil), t.Match.Types...)
	cp.Match.TitleContains = append([]string(nil), t.Match.TitleContains...)
	cp.Steps = append([]ChainTemplateStep(nil), t.Steps...)
	return cp
}

// FindTemplate returns the template with the given ID (case-insensitive),
// consulting the shipped templates first and then any installed operator
// templates.
func FindTemplate(id string) (ChainTemplate, bool) {
	want := strings.ToLower(strings.TrimSpace(id))
	for _, t := range AllTemplates() {
		if strings.ToLower(t.ID) == want {
			return t.clone(), true
		}
	}
	return ChainTemplate{}, false
}

// MatchTemplates returns the templates that apply to a finding, ordered by
// descending match specificity (more needles matched first, then by ID) so the
// caller gets a stable, most-relevant-first list. A non-empty vulnType or title
// is required: templates never match a blank finding.
func MatchTemplates(vulnType, title string) []ChainTemplate {
	haystackType := strings.ToLower(strings.TrimSpace(vulnType))
	haystackTitle := strings.ToLower(strings.TrimSpace(title))
	if haystackType == "" && haystackTitle == "" {
		return nil
	}

	type scored struct {
		t     ChainTemplate
		score int
	}
	var matched []scored
	for _, t := range AllTemplates() {
		score := 0
		for _, needle := range t.Match.Types {
			n := strings.ToLower(strings.TrimSpace(needle))
			if n != "" && haystackType != "" && strings.Contains(haystackType, n) {
				score += 2
			}
		}
		for _, needle := range t.Match.TitleContains {
			n := strings.ToLower(strings.TrimSpace(needle))
			if n != "" && haystackTitle != "" && strings.Contains(haystackTitle, n) {
				score++
			}
		}
		if score > 0 {
			matched = append(matched, scored{t: t.clone(), score: score})
		}
	}

	sort.SliceStable(matched, func(i, j int) bool {
		if matched[i].score != matched[j].score {
			return matched[i].score > matched[j].score
		}
		return matched[i].t.ID < matched[j].t.ID
	})

	out := make([]ChainTemplate, 0, len(matched))
	for _, m := range matched {
		out = append(out, m.t)
	}
	return out
}

// Instantiate materialises the template into deterministic nodes and edges.
// Node IDs are "<template>-<step>" so re-applying the same template produces the
// same IDs. When seedLabel is non-empty it replaces the label of the step whose
// ID is "finding", letting the materialised chain name the specific finding.
func (t ChainTemplate) Instantiate(seedLabel string) ([]Node, []Edge) {
	seedLabel = strings.TrimSpace(seedLabel)

	nodes := make([]Node, 0, len(t.Steps))
	edges := make([]Edge, 0, len(t.Steps))
	var prevID string

	for i, step := range t.Steps {
		nodeID := t.ID + "-" + step.ID
		label := step.Label
		if step.ID == "finding" && seedLabel != "" {
			label = seedLabel
		}

		nodes = append(nodes, Node{
			ID:        nodeID,
			Type:      step.Type,
			Label:     label,
			RiskScore: step.RiskScore,
			Metadata: map[string]interface{}{
				"template": t.ID,
				"step":     step.ID,
				"verified": step.Verified,
			},
		})

		if i > 0 {
			edgeType := step.EdgeType
			if edgeType == "" {
				edgeType = EdgeLeadsTo
			}
			weight := step.Weight
			if weight <= 0 {
				weight = 5
			}
			edges = append(edges, Edge{
				ID:     fmt.Sprintf("%s-%s-%s", t.ID, prevID, step.ID),
				Source: prevID,
				Target: nodeID,
				Type:   edgeType,
				Weight: weight,
			})
		}
		prevID = nodeID
	}

	return nodes, edges
}

// ApplyTemplate materialises a built-in template and saves it as the attack
// chain for a conversation, replacing any existing chain. It returns the saved,
// path-annotated chain. An unknown template ID is an error.
func (b *Builder) ApplyTemplate(conversationID, templateID, seedLabel string) (*Chain, error) {
	tmpl, ok := FindTemplate(templateID)
	if !ok {
		return nil, fmt.Errorf("unknown chain template %q", templateID)
	}
	nodes, edges := tmpl.Instantiate(seedLabel)
	if err := b.saveChain(conversationID, nodes, edges); err != nil {
		return nil, fmt.Errorf("failed to save templated chain: %w", err)
	}
	return b.LoadChainFromDatabase(conversationID)
}
