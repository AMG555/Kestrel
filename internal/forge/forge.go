// Package forge turns a security advisory into a draft attack-chain template.
//
// The chain builder is powerful but non-deterministic, and a human who wants a
// template for a new vulnerability class otherwise writes it by hand. Forge
// closes that gap the disciplined way: it reads an advisory (a CVE JSON 5.x
// record, or plain advisory text), asks a model to draft a chain template
// grounded only in what the advisory says, and validates the result against the
// same schema the attack-chain registry enforces. Nothing is trusted because a
// model wrote it — a draft is unreviewed until a human approves it, and only a
// template that passes validation can be approved or installed.
//
// The model is reached through the Completer seam, so the pipeline is testable
// without a provider and the caller decides which client (and which key) is
// used.
package forge

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"kestrel/internal/atomicfile"
	"kestrel/internal/attackchain"
)

// DraftVersion is the on-disk schema version of a saved draft.
const DraftVersion = 1

// Advisory is a normalized security advisory. Only text is required; the
// structured fields are filled when the input is a CVE JSON record.
type Advisory struct {
	// ID is the advisory identifier (e.g. a CVE id) when one is present.
	ID string `json:"id,omitempty"`
	// Title is a one-line summary.
	Title string `json:"title,omitempty"`
	// Description is the full advisory text the model drafts from.
	Description string `json:"description,omitempty"`
	// AffectedProducts names vendors/products, when the record lists them.
	AffectedProducts []string `json:"affected_products,omitempty"`
	// CWEs are weakness identifiers (e.g. CWE-89), when the record lists them.
	CWEs []string `json:"cwes,omitempty"`
	// References are advisory URLs.
	References []string `json:"references,omitempty"`
	// Severity is a normalized severity label (critical|high|medium|low), when
	// the record states one.
	Severity string `json:"severity,omitempty"`
}

// Digest returns the SHA-256 of the advisory's canonical JSON, so a draft can
// name exactly the advisory it was forged from.
func (a Advisory) Digest() string {
	data, _ := json.Marshal(a)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// Completer performs one model completion. It is the seam between forge and a
// provider, so tests can supply a deterministic response.
type Completer interface {
	Complete(ctx context.Context, system, user string) (string, error)
}

// Review records the human sign-off that promotes a draft from unreviewed to
// installable.
type Review struct {
	Reviewed   bool      `json:"reviewed"`
	ReviewedBy string    `json:"reviewed_by,omitempty"`
	ReviewedAt time.Time `json:"reviewed_at,omitempty"`
}

// Draft is a forged template plus the provenance and review state around it.
type Draft struct {
	Version        int                       `json:"version"`
	AdvisoryID     string                    `json:"advisory_id,omitempty"`
	AdvisoryTitle  string                    `json:"advisory_title,omitempty"`
	AdvisoryDigest string                    `json:"advisory_digest"`
	Model          string                    `json:"model,omitempty"`
	ForgedAt       time.Time                 `json:"forged_at"`
	Template       attackchain.ChainTemplate `json:"template"`
	Issues         []string                  `json:"issues,omitempty"`
	Review         Review                    `json:"review"`
}

// Valid reports whether the drafted template passed validation at forge time.
func (d *Draft) Valid() bool { return len(d.Issues) == 0 }

// Forge drafts a chain template from an advisory. A model or JSON failure is an
// error; a template that parses but fails validation is returned as a draft
// carrying its Issues (Valid() == false) rather than an error, so a human can
// see what the model produced and why it was rejected.
func Forge(ctx context.Context, c Completer, model string, a Advisory) (*Draft, error) {
	if c == nil {
		return nil, fmt.Errorf("no model completer configured")
	}
	system, user := BuildPrompt(a)
	raw, err := c.Complete(ctx, system, user)
	if err != nil {
		return nil, fmt.Errorf("model call failed: %w", err)
	}
	tmpl, err := parseTemplate(raw)
	if err != nil {
		return nil, err
	}
	return &Draft{
		Version:        DraftVersion,
		AdvisoryID:     a.ID,
		AdvisoryTitle:  a.Title,
		AdvisoryDigest: a.Digest(),
		Model:          model,
		ForgedAt:       time.Now().UTC(),
		Template:       tmpl,
		Issues:         attackchain.ValidateTemplate(tmpl),
	}, nil
}

// Approve records a human sign-off on a draft. It refuses to approve a template
// that failed validation, so an invalid template can never reach the registry.
func (d *Draft) Approve(reviewer string, at time.Time) error {
	if d == nil {
		return fmt.Errorf("nil draft")
	}
	if issues := attackchain.ValidateTemplate(d.Template); len(issues) > 0 {
		return fmt.Errorf("draft is not valid and cannot be approved: %s", strings.Join(issues, "; "))
	}
	d.Issues = nil
	d.Review = Review{
		Reviewed:   true,
		ReviewedBy: strings.TrimSpace(reviewer),
		ReviewedAt: at.UTC(),
	}
	return nil
}

// TemplateJSON renders the drafted template as indented JSON, the form an
// operator reviews and the registry installs.
func (d *Draft) TemplateJSON() ([]byte, error) {
	return json.MarshalIndent(d.Template, "", "  ")
}

// SaveDraft writes a draft atomically, 0644 (it holds no secret).
func SaveDraft(path string, d *Draft) error {
	if d == nil {
		return fmt.Errorf("nil draft")
	}
	data, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.WriteFile(path, data, 0o644)
}

// LoadDraft reads a saved draft and rejects an unsupported schema version.
func LoadDraft(path string) (*Draft, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var d Draft
	if err := json.Unmarshal(data, &d); err != nil {
		return nil, fmt.Errorf("parse draft %s: %w", path, err)
	}
	if d.Version != DraftVersion {
		return nil, fmt.Errorf("draft %s has unsupported version %d", path, d.Version)
	}
	return &d, nil
}

// parseTemplate extracts the JSON object from a model response (tolerating a
// Markdown code fence) and decodes it as a chain template.
func parseTemplate(raw string) (attackchain.ChainTemplate, error) {
	obj, err := extractJSONObject(raw)
	if err != nil {
		return attackchain.ChainTemplate{}, err
	}
	var t attackchain.ChainTemplate
	if err := json.Unmarshal(obj, &t); err != nil {
		return attackchain.ChainTemplate{}, fmt.Errorf("model did not return a valid chain template: %w", err)
	}
	return t, nil
}

// extractJSONObject returns the outermost {...} object in s, stripping a fenced
// code block if present.
func extractJSONObject(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "```") {
		if i := strings.IndexByte(s, '\n'); i >= 0 {
			s = s[i+1:]
		}
		if i := strings.LastIndex(s, "```"); i >= 0 {
			s = s[:i]
		}
	}
	start := strings.IndexByte(s, '{')
	end := strings.LastIndexByte(s, '}')
	if start < 0 || end < start {
		return nil, fmt.Errorf("model response contained no JSON object")
	}
	return []byte(s[start : end+1]), nil
}
