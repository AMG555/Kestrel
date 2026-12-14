package playbook

import (
	"context"
	"fmt"
	"strings"

	"kestrel/internal/database"
	"kestrel/internal/workflow"
)

// InstallResult describes what Install did, so a CLI or a tool can report a
// created definition, an updated one, or a no-op, without re-reading the store.
type InstallResult struct {
	// ID is the workflow-definition id the preset was seeded under.
	ID string
	// Version is the definition's version after the call.
	Version int
	// Created is true when no definition existed before the call.
	Created bool
	// Changed is true when the store was written; false means the existing
	// definition was already byte-identical (an idempotent re-install).
	Changed bool
}

// Install validates the named preset with the workflow engine's own validator
// and seeds it into the workflow-definition store under its stable id. It
// refuses to write a graph the engine rejects, so a preset that would not
// compile can never be seeded, and a byte-identical re-install is a no-op
// rather than a version bump — so seeding is safe to repeat.
func Install(ctx context.Context, db *database.DB, name string) (Preset, InstallResult, error) {
	p, ok := Get(name)
	if !ok {
		return Preset{}, InstallResult{}, fmt.Errorf("no such playbook %q (available: %s)", strings.TrimSpace(name), strings.Join(Names(), ", "))
	}
	if db == nil {
		return Preset{}, InstallResult{}, fmt.Errorf("playbook install: no database available")
	}
	if err := workflow.ValidateGraphJSON(ctx, p.Graph); err != nil {
		return Preset{}, InstallResult{}, fmt.Errorf("refusing to install an invalid playbook %q: %w", p.Name, err)
	}

	id := ID(p.Name)
	existing, err := db.GetWorkflowDefinition(id)
	if err != nil {
		return Preset{}, InstallResult{}, fmt.Errorf("look up workflow: %w", err)
	}
	if existing != nil && existing.GraphJSON == p.Graph && existing.Name == p.Title && existing.Description == p.Description {
		return p, InstallResult{ID: id, Version: existing.Version, Created: false, Changed: false}, nil
	}

	wf := &database.WorkflowDefinition{
		ID:          id,
		Name:        p.Title,
		Description: p.Description,
		Version:     1,
		GraphJSON:   p.Graph,
		Enabled:     true,
	}
	if err := db.UpsertWorkflowDefinition(wf); err != nil {
		return Preset{}, InstallResult{}, fmt.Errorf("install playbook: %w", err)
	}
	res := InstallResult{ID: id, Created: existing == nil, Changed: true}
	if existing == nil {
		res.Version = 1
	} else {
		res.Version = existing.Version + 1
	}
	return p, res, nil
}
