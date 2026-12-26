// Package tasktemplate ships Kestrel's built-in engagement task templates:
// small, declarative starting points for repeatable work, grouped by a closed
// category vocabulary and linked to one another by typed relations.
//
// A template is inert data, not an executable artifact. It carries an
// agent-facing instruction, a set of recommended tool recipes and bundled
// wordlists by name, an optional playbook and scan-mode default, and relations
// to other templates. Nothing in a template widens scope, installs a tool or
// runs by itself: the operator or agent still starts a run, and every existing
// guard (scope, egress, approval, budget) applies as it always does.
//
// Built-ins are compiled into the binary. An operator may add their own
// templates as plain JSON files in a configured directory (off by default) or
// import them from a checksummed archive; both paths validate the same schema
// and relation graph before a template can be listed or used. The archive
// format is deterministic and contains no executable content.
package tasktemplate

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// Bounds keep a template small enough to read in one tool response and prevent
// an archive or operator directory from becoming an unbounded data store.
const (
	MaxTemplates           = 64
	MaxTitleChars          = 120
	MaxSummaryChars        = 400
	MaxInstructionChars    = 4000
	MaxTags                = 12
	MaxTagChars            = 32
	MaxRecommendedEntries  = 16
	MaxRelations           = 16
	MaxReferenceNameLength = 64
)

// Relation kinds are a closed vocabulary.
const (
	// RelationPrerequisite means the target template should be run before this one.
	RelationPrerequisite = "prerequisite"
	// RelationFollowUp means the target template is a suggested next step.
	RelationFollowUp = "follow_up"
	// RelationRelated is a non-ordering cross-reference.
	RelationRelated = "related"
)

// Relation links one template to another by id.
type Relation struct {
	Kind   string `json:"kind"`
	Target string `json:"target"`
}

// Template is one reusable task starting point.
type Template struct {
	// ID is the stable lower-case kebab-case identifier.
	ID string `json:"id"`
	// Title is a short human label.
	Title string `json:"title"`
	// Category is one of the closed category ids from Categories.
	Category string `json:"category"`
	// Summary is a one-line description of the job.
	Summary string `json:"summary"`
	// Tags are optional coarse labels for filtering and display.
	Tags []string `json:"tags,omitempty"`
	// Instruction is the starting guidance shown to an operator or agent.
	Instruction string `json:"instruction"`
	// RecommendedTools names shipped tool recipes from tools/*.yaml. These are
	// recommendations only; the template does not install or run them.
	RecommendedTools []string `json:"recommended_tools,omitempty"`
	// RecommendedWordlists names bundled wordlists from internal/wordlist.
	RecommendedWordlists []string `json:"recommended_wordlists,omitempty"`
	// Playbook names a shipped playbook from internal/playbook, if useful.
	Playbook string `json:"playbook,omitempty"`
	// ScanMode is an optional scan-depth tier from internal/scanmode.
	ScanMode string `json:"scan_mode,omitempty"`
	// Relations link this template to other templates.
	Relations []Relation `json:"relations,omitempty"`
}

// Category is one entry in the closed category vocabulary.
type Category struct {
	ID      string `json:"id"`
	Title   string `json:"title"`
	Summary string `json:"summary"`
}

var categories = []Category{
	{ID: "recon", Title: "Reconnaissance", Summary: "Map the authorized surface and record facts without exploitation."},
	{ID: "web", Title: "Web application", Summary: "Review a web surface for common weaknesses and capture evidence candidates."},
	{ID: "api", Title: "API surface", Summary: "Inventory declared and observed API endpoints and review their input and boundary handling."},
	{ID: "identity", Title: "Identity and sessions", Summary: "Review authentication, cookie/token handling and access-control boundaries."},
	{ID: "network", Title: "Network exposure", Summary: "Map reachable network services and review exposed ports and protocols."},
	{ID: "cloud", Title: "Cloud and containers", Summary: "Review cloud, Kubernetes and container configuration for exposure and hardening gaps."},
	{ID: "code", Title: "Source and supply chain", Summary: "Review source, dependencies and infrastructure configuration without executing it."},
	{ID: "triage", Title: "Triage and reporting", Summary: "Consolidate findings, check evidence and verification state, and produce a digest."},
	{ID: "retest", Title: "Retest and regression", Summary: "Re-test a previously reported finding and record what changed."},
}

var categoryByID = func() map[string]Category {
	m := make(map[string]Category, len(categories))
	for _, c := range categories {
		m[c.ID] = c
	}
	return m
}()

// Categories returns the closed category vocabulary in presentation order.
func Categories() []Category {
	out := make([]Category, len(categories))
	copy(out, categories)
	return out
}

// CategoryIDs returns the category ids in presentation order.
func CategoryIDs() []string {
	out := make([]string, 0, len(categories))
	for _, c := range categories {
		out = append(out, c.ID)
	}
	return out
}

// LookupCategory returns the category with the given id.
func LookupCategory(id string) (Category, bool) {
	c, ok := categoryByID[strings.TrimSpace(id)]
	return c, ok
}

var (
	kebabIDPattern = regexp.MustCompile(`^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$`)
	refNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)
)

func isKebabID(id string) bool {
	return len(id) >= 2 && len(id) <= 64 && kebabIDPattern.MatchString(id)
}

func isRefName(name string) bool {
	return len(name) >= 1 && len(name) <= MaxReferenceNameLength && refNamePattern.MatchString(name)
}

func validSingleLine(value string, limit int) bool {
	if strings.TrimSpace(value) == "" || utf8.RuneCountInString(value) > limit {
		return false
	}
	if value != strings.TrimSpace(value) {
		return false
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func validMultiline(value string, limit int) bool {
	if strings.TrimSpace(value) == "" || utf8.RuneCountInString(value) > limit {
		return false
	}
	for _, r := range value {
		if r == '\n' || r == '\t' {
			continue
		}
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func validReferenceList(field string, values []string) []string {
	var issues []string
	if len(values) > MaxRecommendedEntries {
		issues = append(issues, fmt.Sprintf("%s has %d entries, maximum is %d", field, len(values), MaxRecommendedEntries))
	}
	seen := make(map[string]bool, len(values))
	for _, v := range values {
		if !isRefName(v) {
			issues = append(issues, fmt.Sprintf("%s entry %q is not a valid recipe/list name", field, v))
			continue
		}
		if seen[v] {
			issues = append(issues, fmt.Sprintf("%s repeats %q", field, v))
		}
		seen[v] = true
	}
	return issues
}

// ValidateTemplate checks one template's shape and returns human-readable
// issues. An empty result means the template is structurally valid; relation
// targets are checked by ValidateSet / archive validation, which know the
// catalog they are resolved against.
func ValidateTemplate(t Template) []string {
	var issues []string
	if !isKebabID(t.ID) {
		issues = append(issues, fmt.Sprintf("id %q must be lower-case kebab-case, 2-64 characters", t.ID))
	}
	if !validSingleLine(t.Title, MaxTitleChars) {
		issues = append(issues, fmt.Sprintf("title must be a single line of 1-%d characters without surrounding whitespace", MaxTitleChars))
	}
	if _, ok := categoryByID[t.Category]; !ok {
		issues = append(issues, fmt.Sprintf("category %q is not one of %s", t.Category, strings.Join(CategoryIDs(), ", ")))
	}
	if !validSingleLine(t.Summary, MaxSummaryChars) {
		issues = append(issues, fmt.Sprintf("summary must be a single line of 1-%d characters without surrounding whitespace", MaxSummaryChars))
	}
	if len(t.Tags) > MaxTags {
		issues = append(issues, fmt.Sprintf("tags has %d entries, maximum is %d", len(t.Tags), MaxTags))
	}
	seenTags := make(map[string]bool, len(t.Tags))
	for _, tag := range t.Tags {
		if !isKebabID(tag) || len(tag) > MaxTagChars {
			issues = append(issues, fmt.Sprintf("tag %q must be lower-case kebab-case, at most %d characters", tag, MaxTagChars))
			continue
		}
		if seenTags[tag] {
			issues = append(issues, fmt.Sprintf("tags repeats %q", tag))
		}
		seenTags[tag] = true
	}
	if !validMultiline(t.Instruction, MaxInstructionChars) {
		issues = append(issues, fmt.Sprintf("instruction must be 1-%d characters without surrounding whitespace or disallowed control characters", MaxInstructionChars))
	}
	issues = append(issues, validReferenceList("recommended_tools", t.RecommendedTools)...)
	issues = append(issues, validReferenceList("recommended_wordlists", t.RecommendedWordlists)...)
	if t.Playbook != "" && !isKebabID(t.Playbook) {
		issues = append(issues, fmt.Sprintf("playbook %q must be lower-case kebab-case", t.Playbook))
	}
	switch t.ScanMode {
	case "", "quick", "standard", "deep":
	default:
		issues = append(issues, fmt.Sprintf("scan_mode %q must be quick, standard or deep when set", t.ScanMode))
	}
	if len(t.Relations) > MaxRelations {
		issues = append(issues, fmt.Sprintf("relations has %d entries, maximum is %d", len(t.Relations), MaxRelations))
	}
	seenRelations := make(map[string]bool, len(t.Relations))
	for _, rel := range t.Relations {
		key := rel.Kind + "\x00" + rel.Target
		switch rel.Kind {
		case RelationPrerequisite, RelationFollowUp, RelationRelated:
		default:
			issues = append(issues, fmt.Sprintf("relation kind %q must be prerequisite, follow_up or related", rel.Kind))
		}
		if !isKebabID(rel.Target) {
			issues = append(issues, fmt.Sprintf("relation target %q must be a lower-case kebab-case id", rel.Target))
		}
		if rel.Target == t.ID && rel.Target != "" {
			issues = append(issues, "a template cannot relate to itself")
		}
		if seenRelations[key] {
			issues = append(issues, fmt.Sprintf("relation %s -> %s is repeated", rel.Kind, rel.Target))
		}
		seenRelations[key] = true
	}
	return issues
}

// Validate checks one template's shape and returns an error when invalid.
func Validate(t Template) error {
	if issues := ValidateTemplate(t); len(issues) > 0 {
		return fmt.Errorf("invalid task template %q: %s", t.ID, strings.Join(issues, "; "))
	}
	return nil
}

// ValidateSet validates a complete catalog: every template's shape, unique ids,
// relation targets that exist in the set, and an acyclic ordering graph formed
// by prerequisite and follow_up relations. related edges are not ordering
// constraints.
func ValidateSet(templates []Template) []string {
	if len(templates) == 0 {
		return []string{"template set is empty"}
	}
	if len(templates) > MaxTemplates {
		return []string{fmt.Sprintf("template set has %d entries, maximum is %d", len(templates), MaxTemplates)}
	}
	var issues []string
	byID := make(map[string]Template, len(templates))
	for _, t := range templates {
		issues = append(issues, prefixedIssues(t.ID, ValidateTemplate(t))...)
		if prev, dup := byID[t.ID]; dup {
			issues = append(issues, fmt.Sprintf("template id %q is duplicated", prev.ID))
			continue
		}
		byID[t.ID] = t
	}
	for _, t := range templates {
		for _, rel := range t.Relations {
			if rel.Target == "" || rel.Target == t.ID {
				continue
			}
			if _, ok := byID[rel.Target]; !ok {
				issues = append(issues, fmt.Sprintf("template %q relates to unknown template %q", t.ID, rel.Target))
			}
		}
	}
	issues = append(issues, validateOrderingAcyclic(templates)...)
	return issues
}

// ValidateWithBuiltins validates operator-supplied templates together with the
// shipped catalog, so a custom template may relate to a built-in but never
// collide with or orphan it.
func ValidateWithBuiltins(extra []Template) []string {
	return ValidateSet(append(Builtins(), extra...))
}

func prefixedIssues(id string, issues []string) []string {
	out := make([]string, 0, len(issues))
	for _, issue := range issues {
		out = append(out, fmt.Sprintf("%s: %s", id, issue))
	}
	return out
}

func validateOrderingAcyclic(templates []Template) []string {
	adj := make(map[string][]string, len(templates))
	for _, t := range templates {
		for _, rel := range t.Relations {
			switch rel.Kind {
			case RelationFollowUp:
				// t then target
				adj[t.ID] = append(adj[t.ID], rel.Target)
			case RelationPrerequisite:
				// target then t
				adj[rel.Target] = append(adj[rel.Target], t.ID)
			}
		}
	}
	const (
		white = 0
		gray  = 1
		black = 2
	)
	color := make(map[string]int, len(templates))
	var cycleAt string
	var visit func(string) bool
	visit = func(id string) bool {
		color[id] = gray
		for _, next := range adj[id] {
			switch color[next] {
			case gray:
				cycleAt = id
				return true
			case white:
				if visit(next) {
					return true
				}
			}
		}
		color[id] = black
		return false
	}
	for _, t := range templates {
		if color[t.ID] == white {
			if visit(t.ID) {
				return []string{fmt.Sprintf("ordering relations form a cycle involving template %q", cycleAt)}
			}
		}
	}
	return nil
}

// Builtins returns copies of the shipped templates, ordered by id.
func Builtins() []Template {
	out := make([]Template, len(builtinTemplates))
	for i := range builtinTemplates {
		out[i] = cloneTemplate(builtinTemplates[i])
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// BuiltinIDs returns the shipped template ids in sorted order.
func BuiltinIDs() []string {
	out := make([]string, 0, len(builtinTemplates))
	for _, t := range builtinTemplates {
		out = append(out, t.ID)
	}
	sort.Strings(out)
	return out
}

// IsBuiltinID reports whether id matches a shipped template id.
func IsBuiltinID(id string) bool {
	for _, t := range builtinTemplates {
		if t.ID == id {
			return true
		}
	}
	return false
}

// GetBuiltin returns the shipped template with the given id.
func GetBuiltin(id string) (Template, bool) {
	id = strings.TrimSpace(id)
	for _, t := range builtinTemplates {
		if t.ID == id {
			return cloneTemplate(t), true
		}
	}
	return Template{}, false
}

func cloneTemplate(t Template) Template {
	cp := t
	if t.Tags != nil {
		cp.Tags = append([]string(nil), t.Tags...)
	}
	if t.RecommendedTools != nil {
		cp.RecommendedTools = append([]string(nil), t.RecommendedTools...)
	}
	if t.RecommendedWordlists != nil {
		cp.RecommendedWordlists = append([]string(nil), t.RecommendedWordlists...)
	}
	if t.Relations != nil {
		cp.Relations = append([]Relation(nil), t.Relations...)
	}
	return cp
}

// builtinTemplates is the shipped catalog. The test suite pins every
// recommended recipe, wordlist, playbook and scan mode against the real
// registries so a rename cannot leave a dangling recommendation, and checks
// that the relation graph stays acyclic.
var builtinTemplates = []Template{
	{
		ID:       "recon-surface",
		Title:    "Reconnaissance Surface Map",
		Category: "recon",
		Summary:  "Map in-scope hosts and endpoints, record facts, and stop before exploitation.",
		Tags:     []string{"recon", "inventory"},
		Instruction: "Confirm the authorized scope and any enforced scope file before starting. Map the in-scope target's " +
			"reachable hosts, services and endpoints, and record each discovered asset and fact in the bound project. " +
			"Prefer passive sources before active requests, keep rate and depth bounded, and finish with a coverage " +
			"summary that separates what was observed from what could not be assessed. Do not attempt exploitation, " +
			"credential attacks or denial of service.",
		RecommendedTools:     []string{"subfinder", "amass", "tlsx", "nmap"},
		RecommendedWordlists: []string{"subdomains-common"},
		Playbook:             "quick-recon",
		ScanMode:             "quick",
		Relations: []Relation{
			{Kind: RelationFollowUp, Target: "web-app-baseline"},
			{Kind: RelationFollowUp, Target: "api-surface-review"},
			{Kind: RelationRelated, Target: "network-exposure-review"},
		},
	},
	{
		ID:       "web-app-baseline",
		Title:    "Web Application Baseline",
		Category: "web",
		Summary:  "Review an in-scope web application, capture evidence and record candidates for verification.",
		Tags:     []string{"web", "assessment"},
		Instruction: "Start from the recorded recon surface and review the in-scope web application's endpoints, " +
			"parameters and session behavior. Enumerate only within the enforced scope and rate limits; capture the " +
			"request and response that supports any candidate and record it as a suspected finding with a clear " +
			"reproduction. Leave confirmation to the non-LLM verification step and end with a coverage summary that " +
			"names untested areas.",
		RecommendedTools:     []string{"gobuster", "ffuf", "nuclei", "nikto", "http-framework-test"},
		RecommendedWordlists: []string{"paths-common", "params-common"},
		Playbook:             "web-assessment",
		ScanMode:             "standard",
		Relations: []Relation{
			{Kind: RelationPrerequisite, Target: "recon-surface"},
			{Kind: RelationFollowUp, Target: "identity-boundary-review"},
			{Kind: RelationFollowUp, Target: "findings-triage"},
			{Kind: RelationRelated, Target: "api-surface-review"},
		},
	},
	{
		ID:       "api-surface-review",
		Title:    "API Surface Review",
		Category: "api",
		Summary:  "Inventory declared API operations and review input, authentication and authorization boundaries.",
		Tags:     []string{"api", "assessment"},
		Instruction: "Inventory the in-scope API surface from supplied specifications and observed traffic, then review " +
			"declared operations for input handling, authentication and authorization boundaries. Send bounded requests " +
			"only to authorized endpoints, record each tested operation against the coverage ledger, and keep " +
			"candidate issues as suspected findings until a reproducible capture is verified.",
		RecommendedTools:     []string{"api-schema-analyzer", "graphql-scanner", "arjun", "ffuf", "http-framework-test", "jwt-analyzer"},
		RecommendedWordlists: []string{"api-paths-common", "params-common"},
		ScanMode:             "standard",
		Relations: []Relation{
			{Kind: RelationPrerequisite, Target: "recon-surface"},
			{Kind: RelationFollowUp, Target: "findings-triage"},
			{Kind: RelationRelated, Target: "web-app-baseline"},
			{Kind: RelationRelated, Target: "identity-boundary-review"},
		},
	},
	{
		ID:       "identity-boundary-review",
		Title:    "Identity and Session Boundary Review",
		Category: "identity",
		Summary:  "Review login flows, session tokens and role boundaries using only authorized identities.",
		Tags:     []string{"identity", "access-control"},
		Instruction: "Review authentication and session boundaries on the in-scope target: login flows, cookie and " +
			"token attributes, role separation and access-control expectations. Compare only identities you are " +
			"authorized to use, avoid credential stuffing and lockout-inducing volume, and report observations as " +
			"leads until a reproducible finding with evidence is captured.",
		RecommendedTools:     []string{"http-framework-test", "jwt-analyzer", "ffuf"},
		RecommendedWordlists: []string{"api-paths-common"},
		ScanMode:             "standard",
		Relations: []Relation{
			{Kind: RelationFollowUp, Target: "findings-triage"},
			{Kind: RelationRelated, Target: "web-app-baseline"},
			{Kind: RelationRelated, Target: "api-surface-review"},
		},
	},
	{
		ID:       "network-exposure-review",
		Title:    "Network Exposure Review",
		Category: "network",
		Summary:  "Map reachable network services and review exposed ports, protocols and versions.",
		Tags:     []string{"network", "inventory"},
		Instruction: "Map network services on the in-scope hosts and review the exposed ports, protocols and service " +
			"versions. Keep scans rate-limited and non-destructive, do not attempt default-credential or exploit " +
			"actions without an explicitly approved step, and record observed exposure as assets with supporting " +
			"evidence.",
		RecommendedTools:     []string{"nmap", "tlsx", "enum4linux-ng"},
		RecommendedWordlists: []string{"subdomains-common"},
		ScanMode:             "standard",
		Relations: []Relation{
			{Kind: RelationPrerequisite, Target: "recon-surface"},
			{Kind: RelationFollowUp, Target: "findings-triage"},
			{Kind: RelationRelated, Target: "web-app-baseline"},
		},
	},
	{
		ID:       "cloud-posture-review",
		Title:    "Cloud and Container Posture Review",
		Category: "cloud",
		Summary:  "Review authorized cloud, Kubernetes and container configuration without mutating state.",
		Tags:     []string{"cloud", "containers", "configuration"},
		Instruction: "Review the authorized cloud, Kubernetes or container configuration for exposure and hardening " +
			"gaps. Use read-only posture and configuration tools against supplied files or explicitly authorized " +
			"contexts, record each observation with the resource or file it came from, and do not mutate cloud state " +
			"or run write checks.",
		RecommendedTools: []string{"prowler", "scout-suite", "kube-bench", "trivy", "checkov", "terrascan"},
		ScanMode:         "standard",
		Relations: []Relation{
			{Kind: RelationFollowUp, Target: "findings-triage"},
			{Kind: RelationRelated, Target: "source-code-review"},
		},
	},
	{
		ID:       "source-code-review",
		Title:    "Source and Configuration Review",
		Category: "code",
		Summary:  "Review an authorized source tree or diff for security-relevant weaknesses without executing it.",
		Tags:     []string{"code", "review"},
		Instruction: "Review the authorized source tree or supplied diff for security-relevant weaknesses, secrets and " +
			"risky configuration without executing the code. Tie each result to a file and line, distinguish static " +
			"leads from demonstrated issues, and finish with the areas that still require manual review or dynamic " +
			"testing.",
		RecommendedTools: []string{"semgrep", "checkov", "trivy"},
		ScanMode:         "standard",
		Relations: []Relation{
			{Kind: RelationFollowUp, Target: "findings-triage"},
			{Kind: RelationRelated, Target: "cloud-posture-review"},
		},
	},
	{
		ID:       "findings-triage",
		Title:    "Findings Triage and Digest",
		Category: "triage",
		Summary:  "Check evidence and verification state, review near-duplicates, and summarize coverage gaps.",
		Tags:     []string{"triage", "reporting"},
		Instruction: "Consolidate the project's current findings: check their evidence and verification state, review " +
			"near-duplicate clusters without suppressing any finding, and list what remains unverified or out of " +
			"scope. Produce a concise digest that states coverage gaps and never presents an unverified lead as " +
			"confirmed.",
		Playbook: "findings-digest",
		ScanMode: "quick",
		Relations: []Relation{
			{Kind: RelationRelated, Target: "regression-retest"},
		},
	},
	{
		ID:       "regression-retest",
		Title:    "Regression Re-test",
		Category: "retest",
		Summary:  "Re-test a previously reported finding and record whether it is fixed, still present or unclear.",
		Tags:     []string{"retest", "regression"},
		Instruction: "Re-test a previously recorded finding against the current in-scope target using its original " +
			"evidence and reproduction. Record the observed outcome as fixed, still reproducible or cannot confirm, " +
			"preserve the original evidence, and state plainly what changed.",
		RecommendedTools:     []string{"http-framework-test", "nuclei"},
		RecommendedWordlists: []string{"paths-common"},
		Playbook:             "regression-retest",
		ScanMode:             "quick",
		Relations: []Relation{
			{Kind: RelationPrerequisite, Target: "findings-triage"},
			{Kind: RelationRelated, Target: "findings-triage"},
		},
	},
}
