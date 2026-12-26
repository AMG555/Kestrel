// Package companysync parses and validates the bounded inventory payload
// accepted by company inventory sync. The default path is an offline
// caller-supplied JSON document with no network access; the opt-in connector
// in connector.go fetches the same payload shape from one operator-configured,
// SSRF-guarded HTTP JSON endpoint. Only whitelisted fields are accepted.
package companysync

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"

	"kestrel/internal/database"
)

const (
	defaultSource      = "offline-inventory"
	maxSourceRunes     = 100
	maxProjectIDLength = 128
)

// Options bounds an inventory payload. Zero values use safe defaults.
type Options struct {
	MaxBytes    int
	MaxAssets   int
	MaxProjects int
	// DefaultSource is used when the payload omits its source field. Empty
	// keeps the historical offline-inventory default; a connector sets
	// connector:<id> so audit provenance names the configured source.
	DefaultSource string
}

func (o Options) maxBytes() int {
	if o.MaxBytes <= 0 {
		return 1024 * 1024
	}
	return o.MaxBytes
}

func (o Options) maxAssets() int {
	if o.MaxAssets <= 0 {
		return 1000
	}
	return o.MaxAssets
}

func (o Options) maxProjects() int {
	if o.MaxProjects <= 0 {
		return 100
	}
	return o.MaxProjects
}

// Inventory is the validated result of parsing a sync payload.
type Inventory struct {
	Source     string
	Digest     string
	Assets     []*database.Asset
	ProjectIDs []string
}

// assetInput is the closed whitelist of asset fields accepted by inventory
// sync. Unknown JSON fields are rejected by the strict decoder.
type assetInput struct {
	ProjectID         string   `json:"project_id"`
	Host              string   `json:"host"`
	IP                string   `json:"ip"`
	Port              int      `json:"port"`
	Domain            string   `json:"domain"`
	Protocol          string   `json:"protocol"`
	Title             string   `json:"title"`
	Server            string   `json:"server"`
	Country           string   `json:"country"`
	Province          string   `json:"province"`
	City              string   `json:"city"`
	ResponsiblePerson string   `json:"responsible_person"`
	Department        string   `json:"department"`
	BusinessSystem    string   `json:"business_system"`
	Environment       string   `json:"environment"`
	Criticality       string   `json:"criticality"`
	Status            string   `json:"status"`
	Source            string   `json:"source"`
	SourceQuery       string   `json:"source_query"`
	Tags              []string `json:"tags"`
}

type inventoryInput struct {
	Source     string       `json:"source"`
	ProjectIDs []string     `json:"project_ids"`
	Assets     []assetInput `json:"assets"`
}

// Parse validates raw JSON bytes and returns the normalized inventory without
// performing any write. The SHA-256 digest covers the exact raw payload so an
// audit record can identify the submitted document without storing it.
func Parse(raw []byte, opts Options) (*Inventory, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, errors.New("inventory payload is empty")
	}
	if len(raw) > opts.maxBytes() {
		return nil, fmt.Errorf("inventory payload exceeds %d bytes", opts.maxBytes())
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var in inventoryInput
	if err := dec.Decode(&in); err != nil {
		return nil, fmt.Errorf("invalid inventory JSON: %w", err)
	}
	if err := ensureEOF(dec); err != nil {
		return nil, err
	}

	source := strings.TrimSpace(in.Source)
	if source == "" {
		source = strings.TrimSpace(opts.DefaultSource)
		if source == "" {
			source = defaultSource
		}
	}
	if len([]rune(source)) > maxSourceRunes {
		return nil, fmt.Errorf("inventory source cannot exceed %d characters", maxSourceRunes)
	}
	if hasControlRunes(source) {
		return nil, errors.New("inventory source contains control characters")
	}

	if len(in.ProjectIDs) > opts.maxProjects() {
		return nil, fmt.Errorf("inventory project_ids exceeds %d entries", opts.maxProjects())
	}
	projectIDs := make([]string, 0, len(in.ProjectIDs))
	seenProjects := make(map[string]struct{}, len(in.ProjectIDs))
	for i, rawID := range in.ProjectIDs {
		id := strings.TrimSpace(rawID)
		if id == "" {
			return nil, fmt.Errorf("project_ids[%d] cannot be empty", i)
		}
		if len(id) > maxProjectIDLength {
			return nil, fmt.Errorf("project_ids[%d] exceeds %d characters", i, maxProjectIDLength)
		}
		if hasControlRunes(id) {
			return nil, fmt.Errorf("project_ids[%d] contains control characters", i)
		}
		if _, exists := seenProjects[id]; exists {
			continue
		}
		seenProjects[id] = struct{}{}
		projectIDs = append(projectIDs, id)
	}

	if len(in.Assets) > opts.maxAssets() {
		return nil, fmt.Errorf("inventory assets exceeds %d entries", opts.maxAssets())
	}
	assets := make([]*database.Asset, 0, len(in.Assets))
	for i, item := range in.Assets {
		if len(item.Tags) > 30 {
			return nil, fmt.Errorf("assets[%d]: tags cannot exceed 30", i)
		}
		projectID := strings.TrimSpace(item.ProjectID)
		if projectID == "" {
			return nil, fmt.Errorf("assets[%d]: project_id is required", i)
		}
		if len(projectID) > maxProjectIDLength || hasControlRunes(projectID) {
			return nil, fmt.Errorf("assets[%d]: invalid project_id", i)
		}
		asset := &database.Asset{
			ProjectID:         projectID,
			Host:              item.Host,
			IP:                item.IP,
			Port:              item.Port,
			Domain:            item.Domain,
			Protocol:          item.Protocol,
			Title:             item.Title,
			Server:            item.Server,
			Country:           item.Country,
			Province:          item.Province,
			City:              item.City,
			ResponsiblePerson: item.ResponsiblePerson,
			Department:        item.Department,
			BusinessSystem:    item.BusinessSystem,
			Environment:       item.Environment,
			Criticality:       item.Criticality,
			Status:            item.Status,
			Source:            item.Source,
			SourceQuery:       item.SourceQuery,
			Tags:              item.Tags,
		}
		if strings.TrimSpace(asset.Source) == "" {
			asset.Source = source
		}
		if err := database.ValidateAssetInput(asset); err != nil {
			return nil, fmt.Errorf("assets[%d]: %w", i, err)
		}
		assets = append(assets, asset)
	}

	if len(projectIDs) == 0 && len(assets) == 0 {
		return nil, errors.New("inventory payload must include at least one project_ids or assets entry")
	}

	sum := sha256.Sum256(raw)
	return &Inventory{
		Source:     source,
		Digest:     hex.EncodeToString(sum[:]),
		Assets:     assets,
		ProjectIDs: projectIDs,
	}, nil
}

// ReadBounded reads at most maxBytes+1 bytes from r and returns an error when
// the input is larger than the configured cap. It is shared by HTTP and CLI
// callers so both enforce the same bound before parsing.
func ReadBounded(r io.Reader, maxBytes int) ([]byte, error) {
	if maxBytes <= 0 {
		maxBytes = 1024 * 1024
	}
	data, err := io.ReadAll(io.LimitReader(r, int64(maxBytes)+1))
	if err != nil {
		return nil, fmt.Errorf("read inventory payload: %w", err)
	}
	if len(data) > maxBytes {
		return nil, fmt.Errorf("inventory payload exceeds %d bytes", maxBytes)
	}
	return data, nil
}

func ensureEOF(dec *json.Decoder) error {
	var extra interface{}
	err := dec.Decode(&extra)
	if err == io.EOF {
		return nil
	}
	if err == nil {
		return errors.New("invalid inventory JSON: multiple top-level values")
	}
	return fmt.Errorf("invalid inventory JSON: %w", err)
}

func hasControlRunes(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}
