package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"kestrel/internal/artifact"
	"kestrel/internal/clierr"
	"kestrel/internal/config"
	"kestrel/internal/database"

	"go.uber.org/zap"
)

// evidenceCommandOptions configures the `evidence` subcommand.
type evidenceCommandOptions struct {
	// Action is one of list, get, verify.
	Action string
	// Vulnerability is the finding whose evidence to read.
	Vulnerability string
	// JSON emits machine-readable output.
	JSON bool
}

// runEvidenceCommand reads and re-verifies the content-addressed artifacts bound
// to a finding.
//
// list/get read the manifest (get also embeds the bytes); verify re-hashes each
// artifact against its recorded SHA-256 and fails closed on any mismatch, so a
// truncated or tampered capture cannot pass a shell check silently.
func runEvidenceCommand(out io.Writer, opts evidenceCommandOptions, cfg *config.Config) error {
	action := strings.ToLower(strings.TrimSpace(opts.Action))
	switch action {
	case "list", "get", "verify", "show":
	default:
		return clierr.Wrap(clierr.CodeUsage, fmt.Errorf("unknown evidence action %q (want list, get, or verify)", opts.Action))
	}
	vulnID := strings.TrimSpace(opts.Vulnerability)
	if vulnID == "" {
		return clierr.Wrap(clierr.CodeUsage, fmt.Errorf("evidence %s requires a finding id", action))
	}
	if cfg == nil {
		return clierr.Wrap(clierr.CodeConfig, fmt.Errorf("no configuration available"))
	}

	dbPath := strings.TrimSpace(cfg.Database.Path)
	if dbPath == "" {
		dbPath = "data/conversations.db"
	}
	if dir := filepath.Dir(dbPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return clierr.Wrap(clierr.CodeDatabase, fmt.Errorf("create database directory: %w", err))
		}
	}
	db, err := database.NewDB(dbPath, zap.NewNop())
	if err != nil {
		return clierr.Wrap(clierr.CodeDatabase, fmt.Errorf("open database: %w", err))
	}
	defer db.Close()

	list, err := db.ListFindingEvidence(vulnID)
	if err != nil {
		return clierr.Wrap(clierr.CodeDatabase, err)
	}

	includeContent := action == "get" || action == "show"

	if opts.JSON {
		return writeEvidenceJSON(out, vulnID, list, includeContent)
	}

	if len(list) == 0 {
		fmt.Fprintf(out, "finding %s has no bound evidence.\n", vulnID)
		return nil
	}

	tampered := 0
	fmt.Fprintf(out, "finding %s has %d evidence artifact(s):\n", vulnID, len(list))
	for i, e := range list {
		ok := artifact.Verify(e.Content, e.SHA256)
		state := "UNVERIFIED (content does not match its recorded hash)"
		if ok {
			state = "verified"
		} else {
			tampered++
		}
		fmt.Fprintf(out, "\n%d. %s [%s/%s, %s] sha256 %s (%d bytes) — %s\n", i+1, e.ID, e.Kind, e.Role, e.Origin, e.SHA256, e.Size, state)
		if e.Note != "" {
			fmt.Fprintf(out, "   note: %s\n", e.Note)
		}
		if includeContent {
			fmt.Fprintf(out, "   content:\n%s\n", e.Content)
		}
	}
	fmt.Fprintf(out, "\n%d of %d verified.\n", len(list)-tampered, len(list))

	if action == "verify" && tampered > 0 {
		return clierr.Wrap(clierr.CodeRuntime, fmt.Errorf("%d of %d evidence artifact(s) failed verification", tampered, len(list)))
	}
	return nil
}

// evidenceJSONArtifact is one artifact in the JSON view, with the verification
// result recomputed at read time.
type evidenceJSONArtifact struct {
	ID              string `json:"id"`
	VulnerabilityID string `json:"vulnerability_id"`
	Kind            string `json:"kind"`
	Role            string `json:"role"`
	Origin          string `json:"origin"`
	Note            string `json:"note,omitempty"`
	SHA256          string `json:"sha256"`
	Size            int64  `json:"size"`
	Verified        bool   `json:"verified"`
	Content         string `json:"content,omitempty"`
}

func writeEvidenceJSON(out io.Writer, vulnID string, list []*database.FindingEvidence, includeContent bool) error {
	items := make([]evidenceJSONArtifact, 0, len(list))
	for _, e := range list {
		item := evidenceJSONArtifact{
			ID:              e.ID,
			VulnerabilityID: e.VulnerabilityID,
			Kind:            e.Kind,
			Role:            e.Role,
			Origin:          e.Origin,
			Note:            e.Note,
			SHA256:          e.SHA256,
			Size:            e.Size,
			Verified:        artifact.Verify(e.Content, e.SHA256),
		}
		if includeContent {
			item.Content = e.Content
		}
		items = append(items, item)
	}
	payload := map[string]interface{}{
		"vulnerability_id": vulnID,
		"count":            len(items),
		"artifacts":        items,
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(payload)
}
