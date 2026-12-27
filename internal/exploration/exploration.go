// Package exploration models a persistent, per-task exploration graph that is
// anchored to a project's shared asset surface.
//
// A task records what it is trying to achieve (goal), what it plans to do next
// (intent), and what it observed (fact, finding, hint). Directed edges preserve
// lineage between those records, and anchors connect them to project resources
// such as assets, discovered surface nodes, facts or findings. The graph is
// intentionally metadata-only: it records the agent's stated plan and
// observations for coordination and review and is never proof that a target was
// tested or that a finding is valid.
//
// This package is pure: it defines the closed vocabularies, bounds and
// validation. Persistence lives in internal/database and the opt-in MCP tools
// live in internal/app.
package exploration

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// Node kinds. The vocabulary is closed so a graph cannot accumulate arbitrary
// labels that readers would not understand.
const (
	KindGoal    = "goal"
	KindIntent  = "intent"
	KindFact    = "fact"
	KindFinding = "finding"
	KindHint    = "hint"
)

// Edge kinds describe how one node relates to another.
const (
	EdgeSpawns      = "spawns"
	EdgeDerivedFrom = "derived_from"
	EdgeYields      = "yields"
	EdgeProves      = "proves"
)

// Intent lifecycle statuses. Only intent nodes carry a status other than an
// empty string.
const (
	StatusPending   = "pending"
	StatusClaimed   = "claimed"
	StatusCompleted = "completed"
	StatusFailed    = "failed"
	StatusCancelled = "cancelled"
)

// Anchor resource types. Each anchor must point at a real resource owned by the
// same project.
const (
	AnchorAsset   = "asset"
	AnchorFinding = "finding"
	AnchorSurface = "surface"
	AnchorFact    = "fact"
)

// Field bounds keep a single graph row and a single request bounded.
const (
	MaxTitleRunes             = 200
	MaxBodyRunes              = 4000
	MaxResultRunes            = 4000
	MaxLabelRunes             = 200
	MaxNodeIDLen              = 128
	MaxAnchorsPerNode         = 20
	MaxPrerequisitesPerIntent = 20
)

var factKeyRefPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._/-]*$`)

// Node is one exploration-graph node.
//
// Intent nodes may also declare creation-time prerequisites: BlockedBy
// intent IDs that must all complete, AnyOf intent IDs where at least one must
// complete, and RequiredFactKeys naming active project facts whose evidence
// must remain present. Prerequisites are coordination metadata attached to the
// plan; they never widen scope or prove a result. A completed or claimed intent
// whose required fact is later deprecated (or deleted) is reported as
// invalidated until the fact is restored.
type Node struct {
	ID               string    `json:"id"`
	ProjectID        string    `json:"project_id,omitempty"`
	ConversationID   string    `json:"conversation_id,omitempty"`
	Kind             string    `json:"kind"`
	Title            string    `json:"title"`
	Body             string    `json:"body,omitempty"`
	Status           string    `json:"status,omitempty"`
	ClaimedBy        string    `json:"claimed_by,omitempty"`
	Result           string    `json:"result,omitempty"`
	Anchors          []Anchor  `json:"anchors,omitempty"`
	BlockedBy        []string  `json:"blocked_by,omitempty"`
	AnyOf            []string  `json:"any_of,omitempty"`
	RequiredFactKeys []string  `json:"required_fact_keys,omitempty"`
	CreatedAt        time.Time `json:"created_at,omitempty"`
	UpdatedAt        time.Time `json:"updated_at,omitempty"`
}

// Edge is one directed relationship between two exploration nodes.
type Edge struct {
	ID         string    `json:"id"`
	ProjectID  string    `json:"project_id,omitempty"`
	FromNodeID string    `json:"from_node_id"`
	ToNodeID   string    `json:"to_node_id"`
	Kind       string    `json:"kind"`
	Label      string    `json:"label,omitempty"`
	CreatedAt  time.Time `json:"created_at,omitempty"`
}

// Anchor links an exploration node to a shared project resource. ResourceType
// is one of asset, finding, surface or fact and ResourceID is that row's id.
type Anchor struct {
	ResourceType string `json:"resource_type"`
	ResourceID   string `json:"resource_id"`
}

// Graph is a bounded view of one task's persisted exploration graph.
//
// ReadyIntents, BlockedIntents, InvalidatedIntents and IntentReasons are
// derived from the full task graph on every read (never persisted): a pending
// intent is ready when all BlockedBy intents are completed and valid, any AnyOf
// list is satisfied by a completed valid intent, and every RequiredFactKeys fact
// is active. A claimed or completed intent whose prerequisites are no longer
// satisfied is invalidated. These flags are derived coordination state, not
// proof that a target was tested.
type Graph struct {
	ProjectID          string              `json:"project_id"`
	ConversationID     string              `json:"conversation_id"`
	Nodes              []*Node             `json:"nodes"`
	Edges              []*Edge             `json:"edges"`
	NodeCount          int                 `json:"node_count"`
	EdgeCount          int                 `json:"edge_count"`
	OpenIntents        int                 `json:"open_intents"`
	ReadyIntents       []string            `json:"ready_intents"`
	BlockedIntents     []string            `json:"blocked_intents"`
	InvalidatedIntents []string            `json:"invalidated_intents"`
	IntentReasons      map[string][]string `json:"intent_reasons,omitempty"`
	Truncated          bool                `json:"truncated,omitempty"`
}

// NodeFilter narrows a graph read. Empty fields match everything except Kind
// and Status which are optional exact filters.
type NodeFilter struct {
	Kind   string `json:"kind,omitempty"`
	Status string `json:"status,omitempty"`
}

// ClaimOutcome reports the result of one atomic claim attempt. When no ready
// intent exists, Pending, Blocked and BlockedReasons tell the caller whether
// the queue is empty or merely blocked by prerequisites.
type ClaimOutcome struct {
	Intent         *Node               `json:"intent,omitempty"`
	Pending        int                 `json:"pending"`
	Ready          int                 `json:"ready"`
	Blocked        int                 `json:"blocked"`
	BlockedReasons map[string][]string `json:"blocked_reasons,omitempty"`
}

// IntentInput is the prerequisite-relevant slice of one intent used by the
// pure readiness evaluator.
type IntentInput struct {
	ID               string
	Status           string
	BlockedBy        []string
	AnyOf            []string
	RequiredFactKeys []string
}

// IntentReadiness is the derived state of one intent. Ready and Blocked apply
// only to pending intents; Invalidated applies to claimed/completed intents
// whose prerequisites are no longer satisfied. Reasons is a sorted list of
// stable reason codes explaining a block or invalidation.
type IntentReadiness struct {
	IntentID               string   `json:"intent_id"`
	Lifecycle              string   `json:"lifecycle"`
	Ready                  bool     `json:"ready"`
	Blocked                bool     `json:"blocked"`
	Invalidated            bool     `json:"invalidated"`
	PrerequisitesSatisfied bool     `json:"prerequisites_satisfied"`
	Reasons                []string `json:"reasons,omitempty"`
}

// Evaluation is the result of evaluating all intents in one task graph.
type Evaluation struct {
	Intents     map[string]IntentReadiness
	Ready       []string
	Blocked     []string
	Invalidated []string
}

// Reason-code vocabulary for blocked and invalidated intents.
const (
	ReasonAnyOfUnsatisfied          = "any_of_unsatisfied"
	ReasonAnyOfPrefix               = "any_of:"
	ReasonBlockedByPrefix           = "blocked_by:"
	ReasonRequiredFactRevokedPrefix = "required_fact_revoked:"
	ReasonRequiredFactMissingPrefix = "required_fact_missing:"
)

// Fact state values supplied to EvaluateIntents. A missing map key means the
// fact no longer exists; FactDeprecated means it was revoked via deprecation.
const (
	FactActive     = "active"
	FactDeprecated = "deprecated"
)

// MaxNodes and MaxEdges bound a single graph read independently of storage
// limits.
const (
	MaxGraphNodes = 1000
	MaxGraphEdges = 2000
)

// Limits bounds the persisted graph. Non-positive values disable that
// particular check in the storage layer, but callers use configured defaults.
type Limits struct {
	MaxNodes       int
	MaxEdges       int
	MaxOpenIntents int
}

// IsValidKind reports whether kind is in the closed node-kind vocabulary.
func IsValidKind(kind string) bool {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case KindGoal, KindIntent, KindFact, KindFinding, KindHint:
		return true
	}
	return false
}

// IsValidEdgeKind reports whether kind is in the closed edge-kind vocabulary.
func IsValidEdgeKind(kind string) bool {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case EdgeSpawns, EdgeDerivedFrom, EdgeYields, EdgeProves:
		return true
	}
	return false
}

// IsValidIntentStatus reports whether status is a closed intent status.
func IsValidIntentStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case StatusPending, StatusClaimed, StatusCompleted, StatusFailed, StatusCancelled:
		return true
	}
	return false
}

// IsTerminalIntentStatus reports whether an intent may no longer be claimed.
func IsTerminalIntentStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case StatusCompleted, StatusFailed, StatusCancelled:
		return true
	}
	return false
}

// IsValidAnchorType reports whether resourceType is a closed anchor type.
func IsValidAnchorType(resourceType string) bool {
	switch strings.ToLower(strings.TrimSpace(resourceType)) {
	case AnchorAsset, AnchorFinding, AnchorSurface, AnchorFact:
		return true
	}
	return false
}

// NormalizeNode trims and validates a node in place, returning its normalized
// kind. Non-intent nodes may not carry a status, claimed_by or result; intent
// nodes default to pending.
func NormalizeNode(n *Node) error {
	if n == nil {
		return fmt.Errorf("node is nil")
	}
	n.Kind = strings.ToLower(strings.TrimSpace(n.Kind))
	if !IsValidKind(n.Kind) {
		return fmt.Errorf("kind must be one of goal, intent, fact, finding, hint")
	}
	n.Title = strings.TrimSpace(n.Title)
	if n.Title == "" {
		return fmt.Errorf("title is required")
	}
	if utf8.RuneCountInString(n.Title) > MaxTitleRunes {
		return fmt.Errorf("title must be at most %d characters", MaxTitleRunes)
	}
	n.Body = strings.TrimSpace(n.Body)
	if utf8.RuneCountInString(n.Body) > MaxBodyRunes {
		return fmt.Errorf("body must be at most %d characters", MaxBodyRunes)
	}
	n.Status = strings.ToLower(strings.TrimSpace(n.Status))
	n.ClaimedBy = strings.TrimSpace(n.ClaimedBy)
	n.Result = strings.TrimSpace(n.Result)
	if n.Kind != KindIntent {
		if n.Status != "" || n.ClaimedBy != "" || n.Result != "" {
			return fmt.Errorf("status, claimed_by and result are only valid for intent nodes")
		}
	} else {
		if n.Status == "" {
			n.Status = StatusPending
		}
		if !IsValidIntentStatus(n.Status) {
			return fmt.Errorf("intent status must be one of pending, claimed, completed, failed, cancelled")
		}
		if n.Status != StatusPending || n.ClaimedBy != "" || n.Result != "" {
			return fmt.Errorf("a new intent must start pending without a worker or result")
		}
	}
	if n.Kind == KindIntent {
		var err error
		n.BlockedBy, err = normalizeNodeRefs("blocked_by", n.BlockedBy)
		if err != nil {
			return err
		}
		n.AnyOf, err = normalizeNodeRefs("any_of", n.AnyOf)
		if err != nil {
			return err
		}
		n.RequiredFactKeys, err = normalizeFactKeys("required_fact_keys", n.RequiredFactKeys)
		if err != nil {
			return err
		}
		blocked := make(map[string]struct{}, len(n.BlockedBy))
		for _, id := range n.BlockedBy {
			blocked[id] = struct{}{}
		}
		for _, id := range n.AnyOf {
			if _, ok := blocked[id]; ok {
				return fmt.Errorf("blocked_by and any_of cannot both contain intent %q", id)
			}
		}
		total := len(n.BlockedBy) + len(n.AnyOf) + len(n.RequiredFactKeys)
		if total > MaxPrerequisitesPerIntent {
			return fmt.Errorf("at most %d prerequisites are allowed per intent", MaxPrerequisitesPerIntent)
		}
	} else if len(n.BlockedBy) > 0 || len(n.AnyOf) > 0 || len(n.RequiredFactKeys) > 0 {
		return fmt.Errorf("blocked_by, any_of and required_fact_keys are only valid for intent nodes")
	}
	if len(n.Anchors) > MaxAnchorsPerNode {
		return fmt.Errorf("at most %d anchors are allowed per node", MaxAnchorsPerNode)
	}
	seen := make(map[string]struct{}, len(n.Anchors))
	out := make([]Anchor, 0, len(n.Anchors))
	for i, anchor := range n.Anchors {
		normalized, err := NormalizeAnchor(anchor)
		if err != nil {
			return fmt.Errorf("anchors[%d]: %w", i, err)
		}
		key := normalized.ResourceType + ":" + normalized.ResourceID
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, normalized)
	}
	if len(out) == 0 {
		n.Anchors = nil
	} else {
		n.Anchors = out
	}
	return nil
}

func normalizeNodeRefs(field string, refs []string) ([]string, error) {
	if len(refs) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(refs))
	out := make([]string, 0, len(refs))
	for i, raw := range refs {
		ref := strings.TrimSpace(raw)
		if ref == "" {
			return nil, fmt.Errorf("%s[%d]: intent id is empty", field, i)
		}
		if len(ref) > MaxNodeIDLen {
			return nil, fmt.Errorf("%s[%d]: intent id is too long", field, i)
		}
		if strings.ContainsAny(ref, " \t\r\n\x00") {
			return nil, fmt.Errorf("%s[%d]: intent id contains invalid whitespace", field, i)
		}
		if _, ok := seen[ref]; ok {
			continue
		}
		seen[ref] = struct{}{}
		out = append(out, ref)
	}
	return out, nil
}

func normalizeFactKeys(field string, keys []string) ([]string, error) {
	if len(keys) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(keys))
	out := make([]string, 0, len(keys))
	for i, raw := range keys {
		key := strings.TrimSpace(raw)
		if key == "" {
			return nil, fmt.Errorf("%s[%d]: fact key is empty", field, i)
		}
		if len(key) > MaxNodeIDLen || !factKeyRefPattern.MatchString(key) {
			return nil, fmt.Errorf("%s[%d]: fact key format is invalid", field, i)
		}
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, key)
	}
	return out, nil
}

// EvaluateIntents derives readiness and invalidation for every intent in one
// task graph. facts maps project fact keys to FactActive or FactDeprecated; a
// missing key is treated as deleted. The evaluation is pure, deterministic and
// repeatable: restoring a deprecated fact makes derived blocks and
// invalidations disappear on the next evaluation without mutating stored rows.
func EvaluateIntents(intents []IntentInput, facts map[string]string) Evaluation {
	byID := make(map[string]IntentInput, len(intents))
	for _, in := range intents {
		byID[in.ID] = in
	}
	invalidated := make(map[string]bool, len(intents))
	for {
		changed := false
		for _, in := range intents {
			if in.Status != StatusClaimed && in.Status != StatusCompleted {
				continue
			}
			unsatisfied := len(prerequisiteReasons(in, byID, facts, invalidated)) > 0
			if unsatisfied != invalidated[in.ID] {
				invalidated[in.ID] = unsatisfied
				changed = true
			}
		}
		if !changed {
			break
		}
	}

	eval := Evaluation{
		Intents:     make(map[string]IntentReadiness, len(intents)),
		Ready:       make([]string, 0),
		Blocked:     make([]string, 0),
		Invalidated: make([]string, 0),
	}
	for _, in := range intents {
		reasons := prerequisiteReasons(in, byID, facts, invalidated)
		r := IntentReadiness{
			IntentID:               in.ID,
			Lifecycle:              in.Status,
			PrerequisitesSatisfied: len(reasons) == 0,
			Reasons:                reasons,
		}
		switch in.Status {
		case StatusPending:
			if len(reasons) == 0 {
				r.Ready = true
				eval.Ready = append(eval.Ready, in.ID)
			} else {
				r.Blocked = true
				eval.Blocked = append(eval.Blocked, in.ID)
			}
		case StatusClaimed, StatusCompleted:
			if len(reasons) > 0 {
				r.Invalidated = true
				eval.Invalidated = append(eval.Invalidated, in.ID)
			}
		}
		if !r.Blocked && !r.Invalidated {
			r.Reasons = nil
		}
		eval.Intents[in.ID] = r
	}
	sort.Strings(eval.Ready)
	sort.Strings(eval.Blocked)
	sort.Strings(eval.Invalidated)
	return eval
}

func prerequisiteReasons(in IntentInput, byID map[string]IntentInput, facts map[string]string, invalidated map[string]bool) []string {
	reasons := make(map[string]struct{})
	for _, depID := range in.BlockedBy {
		dep, ok := byID[depID]
		switch {
		case !ok:
			reasons[ReasonBlockedByPrefix+depID+":missing"] = struct{}{}
		case dep.Status != StatusCompleted:
			reasons[ReasonBlockedByPrefix+depID+":"+dep.Status] = struct{}{}
		case invalidated[depID]:
			reasons[ReasonBlockedByPrefix+depID+":invalidated"] = struct{}{}
		}
	}
	if len(in.AnyOf) > 0 {
		satisfied := false
		for _, depID := range in.AnyOf {
			if dep, ok := byID[depID]; ok && dep.Status == StatusCompleted && !invalidated[depID] {
				satisfied = true
				break
			}
		}
		if !satisfied {
			reasons[ReasonAnyOfUnsatisfied] = struct{}{}
			for _, depID := range in.AnyOf {
				dep, ok := byID[depID]
				switch {
				case !ok:
					reasons[ReasonAnyOfPrefix+depID+":missing"] = struct{}{}
				case dep.Status != StatusCompleted:
					reasons[ReasonAnyOfPrefix+depID+":"+dep.Status] = struct{}{}
				case invalidated[depID]:
					reasons[ReasonAnyOfPrefix+depID+":invalidated"] = struct{}{}
				}
			}
		}
	}
	for _, key := range in.RequiredFactKeys {
		state, ok := facts[key]
		switch {
		case !ok:
			reasons[ReasonRequiredFactMissingPrefix+key] = struct{}{}
		case state != FactActive:
			// Deprecated (and any unexpected state) fails closed as revoked.
			reasons[ReasonRequiredFactRevokedPrefix+key] = struct{}{}
		}
	}
	if len(reasons) == 0 {
		return nil
	}
	out := make([]string, 0, len(reasons))
	for reason := range reasons {
		out = append(out, reason)
	}
	sort.Strings(out)
	return out
}

// NormalizeAnchor trims and validates one project-resource anchor.
func NormalizeAnchor(a Anchor) (Anchor, error) {
	a.ResourceType = strings.ToLower(strings.TrimSpace(a.ResourceType))
	a.ResourceID = strings.TrimSpace(a.ResourceID)
	if !IsValidAnchorType(a.ResourceType) {
		return Anchor{}, fmt.Errorf("resource_type must be one of asset, finding, surface, fact")
	}
	if a.ResourceID == "" {
		return Anchor{}, fmt.Errorf("resource_id is required")
	}
	if len(a.ResourceID) > MaxNodeIDLen {
		return Anchor{}, fmt.Errorf("resource_id is too long")
	}
	if strings.ContainsAny(a.ResourceID, " \t\r\n\x00") {
		return Anchor{}, fmt.Errorf("resource_id contains invalid whitespace")
	}
	return a, nil
}

// NormalizeEdge trims and validates a directed edge. Self-links are rejected so
// lineage always connects distinct records.
func NormalizeEdge(e *Edge) error {
	if e == nil {
		return fmt.Errorf("edge is nil")
	}
	e.FromNodeID = strings.TrimSpace(e.FromNodeID)
	e.ToNodeID = strings.TrimSpace(e.ToNodeID)
	if e.FromNodeID == "" || e.ToNodeID == "" {
		return fmt.Errorf("from_node_id and to_node_id are required")
	}
	if len(e.FromNodeID) > MaxNodeIDLen || len(e.ToNodeID) > MaxNodeIDLen {
		return fmt.Errorf("node id is too long")
	}
	if e.FromNodeID == e.ToNodeID {
		return fmt.Errorf("an edge cannot connect a node to itself")
	}
	e.Kind = strings.ToLower(strings.TrimSpace(e.Kind))
	if !IsValidEdgeKind(e.Kind) {
		return fmt.Errorf("edge kind must be one of spawns, derived_from, yields, proves")
	}
	e.Label = strings.TrimSpace(e.Label)
	if utf8.RuneCountInString(e.Label) > MaxLabelRunes {
		return fmt.Errorf("label must be at most %d characters", MaxLabelRunes)
	}
	return nil
}

// ValidateIntentClaim validates the worker label for claiming an intent.
func ValidateIntentClaim(claimedBy string) (string, error) {
	claimedBy = strings.TrimSpace(claimedBy)
	if claimedBy == "" {
		return "", fmt.Errorf("claimed_by is required")
	}
	if utf8.RuneCountInString(claimedBy) > 100 {
		return "", fmt.Errorf("claimed_by must be at most 100 characters")
	}
	return claimedBy, nil
}

// ValidateIntentOutcome validates a terminal or release transition for an
// intent node. The allowed target statuses are completed, failed, cancelled and
// pending (releasing a claim back to the queue).
func ValidateIntentOutcome(status, result string) (string, string, error) {
	status = strings.ToLower(strings.TrimSpace(status))
	switch status {
	case StatusCompleted, StatusFailed, StatusCancelled, StatusPending:
	default:
		return "", "", fmt.Errorf("status must be one of completed, failed, cancelled, pending")
	}
	result = strings.TrimSpace(result)
	if utf8.RuneCountInString(result) > MaxResultRunes {
		return "", "", fmt.Errorf("result must be at most %d characters", MaxResultRunes)
	}
	if status == StatusCompleted && result == "" {
		return "", "", fmt.Errorf("result is required when completing an intent")
	}
	if status == StatusPending && result != "" {
		return "", "", fmt.Errorf("result is only valid when finishing an intent")
	}
	return status, result, nil
}
