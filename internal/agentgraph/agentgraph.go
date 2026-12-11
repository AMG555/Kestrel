// Package agentgraph models a snapshot of a supervised run's agent graph.
//
// A supervised run is a team: one coordinator and the specialist sub-agents it
// delegates to. When the process dies mid-run — or a run parks on budget — the
// team is what must survive, because a resumed run that has lost track of who
// was doing what restarts from scratch. The snapshot is that record: the agents,
// their parent/child links, and each agent's status from a closed vocabulary,
// so a run can be inspected and (by an operator or a resumer) continued with its
// team intact.
//
// The package is pure: it defines the snapshot, its closed vocabularies, its
// canonicalization and validation. The datastore persists it; the caller decides
// what "resume" means.
package agentgraph

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// Bounds keep one snapshot a description of a team, not a data dump.
const (
	// MaxAgents bounds how many agents a snapshot may describe.
	MaxAgents = 200
	// MaxIDRunes bounds an agent id.
	MaxIDRunes = 64
	// MaxNameRunes bounds an agent name.
	MaxNameRunes = 128
	// MaxFieldRunes bounds a short free-text field (role, task).
	MaxFieldRunes = 500
	// MaxSummaryRunes bounds an agent's summary.
	MaxSummaryRunes = 4000
)

// Status is the closed lifecycle of one agent in a run.
type Status string

const (
	// StatusRunning means the agent is executing now.
	StatusRunning Status = "running"
	// StatusWaiting means the agent has been created but is not executing.
	StatusWaiting Status = "waiting"
	// StatusCompleted means the agent finished its task.
	StatusCompleted Status = "completed"
	// StatusStopped means the agent was deliberately stopped (e.g. a cleanup).
	StatusStopped Status = "stopped"
	// StatusCrashed means the agent's execution died unexpectedly.
	StatusCrashed Status = "crashed"
	// StatusFailed means the agent ran but its task failed.
	StatusFailed Status = "failed"
	// StatusBudgetPaused means the agent parked because the run's budget was spent.
	StatusBudgetPaused Status = "budget_paused"
)

// ValidStatus reports whether s is a known status.
func ValidStatus(s Status) bool {
	switch s {
	case StatusRunning, StatusWaiting, StatusCompleted, StatusStopped, StatusCrashed, StatusFailed, StatusBudgetPaused:
		return true
	default:
		return false
	}
}

// Terminal reports whether s is an end state — an agent in a terminal state is
// neither executing nor waiting to execute.
func Terminal(s Status) bool {
	switch s {
	case StatusCompleted, StatusStopped, StatusCrashed, StatusFailed:
		return true
	default:
		return false
	}
}

// Agent is one node of the graph.
type Agent struct {
	ID        string    `json:"id"`
	Name      string    `json:"name,omitempty"`
	Role      string    `json:"role,omitempty"`
	ParentID  string    `json:"parent_id,omitempty"`
	Status    Status    `json:"status"`
	Task      string    `json:"task,omitempty"`
	Summary   string    `json:"summary,omitempty"`
	StartedAt time.Time `json:"started_at,omitempty"`
	UpdatedAt time.Time `json:"updated_at,omitempty"`
}

// Snapshot is the persisted graph of one run.
type Snapshot struct {
	ConversationID string    `json:"conversation_id"`
	ProjectID      string    `json:"project_id,omitempty"`
	Orchestration  string    `json:"orchestration,omitempty"`
	RootID         string    `json:"root_id"`
	Agents         []Agent   `json:"agents"`
	Version        int       `json:"version"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// Member describes a configured sub-agent when building a snapshot from a team.
type Member struct {
	ID   string
	Name string
	Role string
}

// FromTeam builds the initial snapshot of a run's team: one running coordinator
// (the root) and one waiting child per configured member. A member without a
// usable id is skipped.
func FromTeam(orchestration, rootID, rootName string, members []Member) *Snapshot {
	rootID = strings.TrimSpace(rootID)
	if rootID == "" {
		rootID = "coordinator"
	}
	s := &Snapshot{
		Orchestration: strings.TrimSpace(orchestration),
		RootID:        rootID,
		Agents:        []Agent{{ID: rootID, Name: strings.TrimSpace(rootName), Status: StatusRunning}},
	}
	seen := map[string]struct{}{rootID: {}}
	for _, m := range members {
		id := strings.TrimSpace(m.ID)
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		s.Agents = append(s.Agents, Agent{
			ID:       id,
			Name:     strings.TrimSpace(m.Name),
			Role:     strings.TrimSpace(m.Role),
			ParentID: rootID,
			Status:   StatusWaiting,
		})
	}
	return s
}

// Normalize canonicalizes a snapshot in place — trims free text, defaults an
// agent's status to waiting, drops duplicate agent ids (keeping the first) and
// sorts the agents deterministically (root first, then by id) — then validates
// it. Sorting makes a snapshot byte-stable across saves so equal graphs compare
// equal.
func (s *Snapshot) Normalize() error {
	if s == nil {
		return fmt.Errorf("snapshot is nil")
	}
	s.ConversationID = strings.TrimSpace(s.ConversationID)
	s.ProjectID = strings.TrimSpace(s.ProjectID)
	s.Orchestration = strings.TrimSpace(s.Orchestration)
	s.RootID = strings.TrimSpace(s.RootID)
	if s.Version <= 0 {
		s.Version = 1
	}

	cleaned := make([]Agent, 0, len(s.Agents))
	seen := map[string]struct{}{}
	for _, a := range s.Agents {
		a.ID = strings.TrimSpace(a.ID)
		if a.ID == "" {
			continue
		}
		if _, dup := seen[a.ID]; dup {
			continue
		}
		seen[a.ID] = struct{}{}
		a.Name = truncateRunes(strings.TrimSpace(a.Name), MaxNameRunes)
		a.Role = truncateRunes(strings.TrimSpace(a.Role), MaxFieldRunes)
		a.Task = truncateRunes(strings.TrimSpace(a.Task), MaxFieldRunes)
		a.Summary = truncateRunes(strings.TrimSpace(a.Summary), MaxSummaryRunes)
		a.ParentID = strings.TrimSpace(a.ParentID)
		if strings.TrimSpace(string(a.Status)) == "" {
			a.Status = StatusWaiting
		}
		a.Status = Status(strings.ToLower(strings.TrimSpace(string(a.Status))))
		cleaned = append(cleaned, a)
	}
	sort.SliceStable(cleaned, func(i, j int) bool {
		ri := cleaned[i].ID == s.RootID
		rj := cleaned[j].ID == s.RootID
		if ri != rj {
			return ri
		}
		return cleaned[i].ID < cleaned[j].ID
	})
	s.Agents = cleaned
	return s.Validate()
}

// Validate checks a normalized snapshot without mutating it.
func (s *Snapshot) Validate() error {
	if s == nil {
		return fmt.Errorf("snapshot is nil")
	}
	if s.RootID == "" {
		return fmt.Errorf("snapshot requires a root agent")
	}
	if len(s.Agents) == 0 {
		return fmt.Errorf("snapshot requires at least one agent")
	}
	if len(s.Agents) > MaxAgents {
		return fmt.Errorf("snapshot has too many agents (max %d)", MaxAgents)
	}
	byID := make(map[string]Agent, len(s.Agents))
	for _, a := range s.Agents {
		if a.ID == "" {
			return fmt.Errorf("an agent has no id")
		}
		if len([]rune(a.ID)) > MaxIDRunes {
			return fmt.Errorf("agent id %q is too long (max %d characters)", a.ID, MaxIDRunes)
		}
		if _, dup := byID[a.ID]; dup {
			return fmt.Errorf("duplicate agent id %q", a.ID)
		}
		if !ValidStatus(a.Status) {
			return fmt.Errorf("agent %q has an invalid status %q", a.ID, a.Status)
		}
		byID[a.ID] = a
	}
	root, ok := byID[s.RootID]
	if !ok {
		return fmt.Errorf("root agent %q is not in the snapshot", s.RootID)
	}
	if root.ParentID != "" {
		return fmt.Errorf("root agent %q must not have a parent", s.RootID)
	}
	for _, a := range s.Agents {
		if a.ID == s.RootID {
			continue
		}
		if a.ParentID == "" {
			return fmt.Errorf("agent %q has no parent", a.ID)
		}
		if _, ok := byID[a.ParentID]; !ok {
			return fmt.Errorf("agent %q references unknown parent %q", a.ID, a.ParentID)
		}
	}
	if err := s.checkAcyclic(byID); err != nil {
		return err
	}
	return nil
}

// checkAcyclic rejects a parent chain that loops back on itself.
func (s *Snapshot) checkAcyclic(byID map[string]Agent) error {
	for id := range byID {
		seen := map[string]struct{}{}
		for cur := id; cur != ""; {
			if _, loop := seen[cur]; loop {
				return fmt.Errorf("agent graph contains a cycle at %q", cur)
			}
			seen[cur] = struct{}{}
			a, ok := byID[cur]
			if !ok {
				break
			}
			cur = a.ParentID
		}
	}
	return nil
}

// Root returns the root agent, or nil.
func (s *Snapshot) Root() *Agent {
	return s.Find(s.RootID)
}

// Find returns a copy of the agent with the given id, or nil.
func (s *Snapshot) Find(id string) *Agent {
	for i := range s.Agents {
		if s.Agents[i].ID == id {
			a := s.Agents[i]
			return &a
		}
	}
	return nil
}

// Children returns the agents whose parent is id, in deterministic order.
func (s *Snapshot) Children(id string) []Agent {
	out := make([]Agent, 0)
	for _, a := range s.Agents {
		if a.ParentID == id {
			out = append(out, a)
		}
	}
	return out
}

// SetStatus updates one agent's status and (optionally) summary in place. An
// empty summary leaves the existing one untouched.
func (s *Snapshot) SetStatus(id string, status Status, summary string) error {
	if s == nil {
		return fmt.Errorf("snapshot is nil")
	}
	status = Status(strings.ToLower(strings.TrimSpace(string(status))))
	if !ValidStatus(status) {
		return fmt.Errorf("invalid status %q", status)
	}
	for i := range s.Agents {
		if s.Agents[i].ID != id {
			continue
		}
		s.Agents[i].Status = status
		if summary != "" {
			s.Agents[i].Summary = truncateRunes(strings.TrimSpace(summary), MaxSummaryRunes)
		}
		if Terminal(status) && s.Agents[i].UpdatedAt.IsZero() {
			s.Agents[i].UpdatedAt = time.Now().UTC()
		}
		return nil
	}
	return fmt.Errorf("agent %q is not in the snapshot", id)
}

// Resumable reports whether the snapshot still has work outstanding: any agent
// that is running, waiting or parked on budget. A snapshot of a cleanly finished
// run is not resumable.
func (s *Snapshot) Resumable() bool {
	if s == nil {
		return false
	}
	for _, a := range s.Agents {
		if !Terminal(a.Status) {
			return true
		}
	}
	return false
}

func truncateRunes(s string, limit int) string {
	if limit <= 0 {
		return s
	}
	r := []rune(s)
	if len(r) <= limit {
		return s
	}
	return string(r[:limit])
}
