package database

import (
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"kestrel/internal/apispec"

	"github.com/google/uuid"
)

const maxAPISpecSourceRunes = 4096

// SaveAPISpecInventory persists a parsed OpenAPI/Swagger/Postman declared-surface
// inventory for a project. One active inventory is kept per (project, source):
// re-ingesting the same source updates the metadata and replaces its declared
// operations in place while preserving the inventory id. Only declared metadata
// and the source's SHA-256 are stored; raw specification bytes are not.
func (db *DB) SaveAPISpecInventory(inv *apispec.Inventory) (*apispec.Inventory, error) {
	if inv == nil {
		return nil, fmt.Errorf("api specification inventory is nil")
	}
	stored := *inv
	stored.ProjectID = strings.TrimSpace(stored.ProjectID)
	stored.ConversationID = strings.TrimSpace(stored.ConversationID)
	stored.SourceKind = strings.TrimSpace(stored.SourceKind)
	stored.Source = strings.TrimSpace(stored.Source)
	stored.Format = strings.TrimSpace(stored.Format)
	stored.SpecSHA256 = strings.ToLower(strings.TrimSpace(stored.SpecSHA256))
	stored.Title = strings.TrimSpace(stored.Title)
	stored.Version = strings.TrimSpace(stored.Version)
	if stored.ProjectID == "" {
		return nil, fmt.Errorf("project id is required")
	}
	if stored.SourceKind == "" {
		return nil, fmt.Errorf("api specification source kind is required")
	}
	if stored.Source == "" {
		return nil, fmt.Errorf("api specification source is required")
	}
	switch stored.Format {
	case "", apispec.FormatOpenAPI3, apispec.FormatSwagger2, apispec.FormatPostman21:
	default:
		return nil, fmt.Errorf("api specification format %q is not supported", stored.Format)
	}
	if len([]rune(stored.Source)) > maxAPISpecSourceRunes {
		return nil, fmt.Errorf("api specification source is too long (max %d characters)", maxAPISpecSourceRunes)
	}
	if len(stored.SpecSHA256) != 64 {
		return nil, fmt.Errorf("api specification sha256 must be 64 hex characters")
	}
	if _, err := hex.DecodeString(stored.SpecSHA256); err != nil {
		return nil, fmt.Errorf("api specification sha256 is not valid hex: %w", err)
	}

	ops := make([]apispec.Operation, 0, len(stored.Operations))
	seenKeys := make(map[string]bool, len(stored.Operations))
	for _, op := range stored.Operations {
		op.Method = strings.ToUpper(strings.TrimSpace(op.Method))
		op.Path = strings.TrimSpace(op.Path)
		if !apispec.IsHTTPMethod(op.Method) {
			return nil, fmt.Errorf("api operation has unsupported method %q", op.Method)
		}
		if !strings.HasPrefix(op.Path, "/") {
			return nil, fmt.Errorf("api operation path %q must start with /", op.Path)
		}
		key := apispec.OperationKey(op.Method, op.Path)
		if seenKeys[key] {
			return nil, fmt.Errorf("duplicate api operation %q", key)
		}
		seenKeys[key] = true
		ops = append(ops, op)
	}
	stored.Operations = ops
	if stored.OperationCount != 0 && stored.OperationCount != len(ops) {
		return nil, fmt.Errorf("api specification operation_count %d does not match %d operations", stored.OperationCount, len(ops))
	}
	stored.OperationCount = len(ops)

	baseURLsJSON, err := marshalJSONList(stored.BaseURLs)
	if err != nil {
		return nil, fmt.Errorf("encode api base URLs: %w", err)
	}
	unresolvedJSON, err := marshalJSONList(stored.Unresolved)
	if err != nil {
		return nil, fmt.Errorf("encode api unresolved URLs: %w", err)
	}
	if stored.IngestedAt.IsZero() {
		stored.IngestedAt = time.Now().UTC()
	} else {
		stored.IngestedAt = stored.IngestedAt.UTC()
	}

	tx, err := db.Begin()
	if err != nil {
		return nil, fmt.Errorf("begin api inventory save: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var existingID string
	err = tx.QueryRow(
		`SELECT id FROM api_spec_inventories WHERE project_id = ? AND source = ?`,
		stored.ProjectID, stored.Source,
	).Scan(&existingID)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		stored.ID = uuid.New().String()
		if _, err := tx.Exec(
			`INSERT INTO api_spec_inventories
				(id, project_id, conversation_id, source_kind, source, format, spec_sha256, title, version,
				 base_urls_json, unresolved_json, operation_count, truncated, unresolved_refs, ingested_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			stored.ID, stored.ProjectID, stored.ConversationID, stored.SourceKind, stored.Source, stored.Format,
			stored.SpecSHA256, stored.Title, stored.Version, baseURLsJSON, unresolvedJSON,
			stored.OperationCount, boolToInt(stored.Truncated), stored.UnresolvedRefs, stored.IngestedAt,
		); err != nil {
			return nil, fmt.Errorf("insert api specification inventory failed: %w", err)
		}
	case err != nil:
		return nil, fmt.Errorf("lookup api specification inventory failed: %w", err)
	default:
		stored.ID = existingID
		if _, err := tx.Exec(
			`UPDATE api_spec_inventories SET
				conversation_id = ?, source_kind = ?, format = ?, spec_sha256 = ?, title = ?, version = ?,
				base_urls_json = ?, unresolved_json = ?, operation_count = ?, truncated = ?,
				unresolved_refs = ?, ingested_at = ?
			 WHERE id = ? AND project_id = ?`,
			stored.ConversationID, stored.SourceKind, stored.Format, stored.SpecSHA256, stored.Title, stored.Version,
			baseURLsJSON, unresolvedJSON, stored.OperationCount, boolToInt(stored.Truncated),
			stored.UnresolvedRefs, stored.IngestedAt, stored.ID, stored.ProjectID,
		); err != nil {
			return nil, fmt.Errorf("update api specification inventory failed: %w", err)
		}
		if _, err := tx.Exec(
			`DELETE FROM api_spec_operations WHERE inventory_id = ? AND project_id = ?`,
			stored.ID, stored.ProjectID,
		); err != nil {
			return nil, fmt.Errorf("replace api specification operations failed: %w", err)
		}
	}

	for ordinal, op := range stored.Operations {
		tagsJSON, err := marshalJSONList(op.Tags)
		if err != nil {
			return nil, fmt.Errorf("encode tags for %s: %w", op.Key(), err)
		}
		paramsJSON, err := marshalJSONList(op.Parameters)
		if err != nil {
			return nil, fmt.Errorf("encode parameters for %s: %w", op.Key(), err)
		}
		contentTypesJSON, err := marshalJSONList(op.RequestContentTypes)
		if err != nil {
			return nil, fmt.Errorf("encode request content types for %s: %w", op.Key(), err)
		}
		securityJSON, err := marshalJSONList(op.SecuritySchemes)
		if err != nil {
			return nil, fmt.Errorf("encode security schemes for %s: %w", op.Key(), err)
		}
		if _, err := tx.Exec(
			`INSERT INTO api_spec_operations
				(id, inventory_id, project_id, method, path, operation_id, summary, tags_json, deprecated,
				 parameters_json, request_content_types_json, security_schemes_json, auth_required, ordinal)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			uuid.New().String(), stored.ID, stored.ProjectID, op.Method, op.Path, op.OperationID, op.Summary,
			tagsJSON, boolToInt(op.Deprecated), paramsJSON, contentTypesJSON, securityJSON,
			boolToInt(op.AuthRequired), ordinal,
		); err != nil {
			return nil, fmt.Errorf("insert api operation %s failed: %w", op.Key(), err)
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit api inventory save failed: %w", err)
	}
	return &stored, nil
}

// GetAPISpecInventory returns one project inventory with its declared
// operations, or (nil, nil) when the inventory does not exist in that project.
func (db *DB) GetAPISpecInventory(projectID, inventoryID string) (*apispec.Inventory, error) {
	projectID = strings.TrimSpace(projectID)
	inventoryID = strings.TrimSpace(inventoryID)
	if projectID == "" {
		return nil, fmt.Errorf("project id is required")
	}
	if inventoryID == "" {
		return nil, fmt.Errorf("api specification inventory id is required")
	}
	var inv apispec.Inventory
	var baseURLsJSON, unresolvedJSON, ingestedAt string
	var truncated int
	err := db.QueryRow(
		`SELECT id, project_id, COALESCE(conversation_id,''), source_kind, source, format, spec_sha256,
		        title, version, base_urls_json, unresolved_json, operation_count, truncated,
		        unresolved_refs, ingested_at
		 FROM api_spec_inventories WHERE id = ? AND project_id = ?`,
		inventoryID, projectID,
	).Scan(
		&inv.ID, &inv.ProjectID, &inv.ConversationID, &inv.SourceKind, &inv.Source, &inv.Format, &inv.SpecSHA256,
		&inv.Title, &inv.Version, &baseURLsJSON, &unresolvedJSON, &inv.OperationCount, &truncated,
		&inv.UnresolvedRefs, &ingestedAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("get api specification inventory failed: %w", err)
	}
	inv.Truncated = truncated != 0
	inv.IngestedAt = parseDBTime(ingestedAt)
	if err := json.Unmarshal([]byte(baseURLsJSON), &inv.BaseURLs); err != nil {
		return nil, fmt.Errorf("decode api specification base URLs: %w", err)
	}
	if err := json.Unmarshal([]byte(unresolvedJSON), &inv.Unresolved); err != nil {
		return nil, fmt.Errorf("decode api specification unresolved URLs: %w", err)
	}
	ops, err := db.listAPISpecOperations(projectID, inventoryID)
	if err != nil {
		return nil, err
	}
	inv.Operations = ops
	return &inv, nil
}

// ListAPISpecInventories returns a project's active inventories in stable
// source order. Operations are not loaded; call GetAPISpecInventory to include
// them.
func (db *DB) ListAPISpecInventories(projectID string) ([]*apispec.Inventory, error) {
	projectID = strings.TrimSpace(projectID)
	if projectID == "" {
		return nil, fmt.Errorf("project id is required")
	}
	rows, err := db.Query(
		`SELECT id, project_id, COALESCE(conversation_id,''), source_kind, source, format, spec_sha256,
		        title, version, base_urls_json, unresolved_json, operation_count, truncated,
		        unresolved_refs, ingested_at
		 FROM api_spec_inventories WHERE project_id = ?
		 ORDER BY LOWER(source) ASC, source ASC, id ASC`,
		projectID,
	)
	if err != nil {
		return nil, fmt.Errorf("list api specification inventories failed: %w", err)
	}
	defer rows.Close()
	out := make([]*apispec.Inventory, 0)
	for rows.Next() {
		var inv apispec.Inventory
		var baseURLsJSON, unresolvedJSON, ingestedAt string
		var truncated int
		if err := rows.Scan(
			&inv.ID, &inv.ProjectID, &inv.ConversationID, &inv.SourceKind, &inv.Source, &inv.Format, &inv.SpecSHA256,
			&inv.Title, &inv.Version, &baseURLsJSON, &unresolvedJSON, &inv.OperationCount, &truncated,
			&inv.UnresolvedRefs, &ingestedAt,
		); err != nil {
			return nil, fmt.Errorf("scan api specification inventory failed: %w", err)
		}
		inv.Truncated = truncated != 0
		inv.IngestedAt = parseDBTime(ingestedAt)
		if err := json.Unmarshal([]byte(baseURLsJSON), &inv.BaseURLs); err != nil {
			return nil, fmt.Errorf("decode api specification base URLs: %w", err)
		}
		if err := json.Unmarshal([]byte(unresolvedJSON), &inv.Unresolved); err != nil {
			return nil, fmt.Errorf("decode api specification unresolved URLs: %w", err)
		}
		out = append(out, &inv)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate api specification inventories failed: %w", err)
	}
	return out, nil
}

func (db *DB) listAPISpecOperations(projectID, inventoryID string) ([]apispec.Operation, error) {
	rows, err := db.Query(
		`SELECT method, path, COALESCE(operation_id,''), COALESCE(summary,''), tags_json, deprecated,
		        parameters_json, request_content_types_json, security_schemes_json, auth_required
		 FROM api_spec_operations WHERE inventory_id = ? AND project_id = ?
		 ORDER BY ordinal ASC, method ASC, path ASC`,
		inventoryID, projectID,
	)
	if err != nil {
		return nil, fmt.Errorf("list api operations failed: %w", err)
	}
	defer rows.Close()
	ops := make([]apispec.Operation, 0)
	for rows.Next() {
		var op apispec.Operation
		var tagsJSON, paramsJSON, contentTypesJSON, securityJSON string
		var deprecated, authRequired int
		if err := rows.Scan(
			&op.Method, &op.Path, &op.OperationID, &op.Summary, &tagsJSON, &deprecated,
			&paramsJSON, &contentTypesJSON, &securityJSON, &authRequired,
		); err != nil {
			return nil, fmt.Errorf("scan api operation failed: %w", err)
		}
		op.Deprecated = deprecated != 0
		op.AuthRequired = authRequired != 0
		if err := json.Unmarshal([]byte(tagsJSON), &op.Tags); err != nil {
			return nil, fmt.Errorf("decode tags for api operation %s: %w", op.Key(), err)
		}
		if err := json.Unmarshal([]byte(paramsJSON), &op.Parameters); err != nil {
			return nil, fmt.Errorf("decode parameters for api operation %s: %w", op.Key(), err)
		}
		if err := json.Unmarshal([]byte(contentTypesJSON), &op.RequestContentTypes); err != nil {
			return nil, fmt.Errorf("decode request content types for api operation %s: %w", op.Key(), err)
		}
		if err := json.Unmarshal([]byte(securityJSON), &op.SecuritySchemes); err != nil {
			return nil, fmt.Errorf("decode security schemes for api operation %s: %w", op.Key(), err)
		}
		ops = append(ops, op)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate api operations failed: %w", err)
	}
	return ops, nil
}

func marshalJSONList(value interface{}) (string, error) {
	switch v := value.(type) {
	case nil:
		return "[]", nil
	case []string:
		if v == nil {
			return "[]", nil
		}
	case []apispec.Parameter:
		if v == nil {
			return "[]", nil
		}
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	if string(encoded) == "null" {
		return "[]", nil
	}
	return string(encoded), nil
}
