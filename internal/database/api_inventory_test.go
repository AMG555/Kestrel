package database

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kestrel/internal/apispec"

	"go.uber.org/zap"
)

func validInventory(projectID, source string, ops ...apispec.Operation) *apispec.Inventory {
	return &apispec.Inventory{
		ProjectID:      projectID,
		ConversationID: "conv-1",
		SourceKind:     "workspace_file",
		Source:         source,
		Format:         apispec.FormatOpenAPI3,
		SpecSHA256:     strings.Repeat("a", 64),
		Title:          "Payments",
		Version:        "1.0",
		BaseURLs:       []string{"https://api.example.test"},
		Unresolved:     []string{"/relative"},
		OperationCount: len(ops),
		Operations:     ops,
		IngestedAt:     time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC),
	}
}

func TestAPISpecInventorySaveGetListUpsertAndCascade(t *testing.T) {
	db := newCoverageTestDB(t)
	proj, err := db.CreateProject(&Project{Name: "API"})
	if err != nil {
		t.Fatal(err)
	}
	other, err := db.CreateProject(&Project{Name: "Other"})
	if err != nil {
		t.Fatal(err)
	}

	firstOps := []apispec.Operation{
		{
			Method:              "GET",
			Path:                "/pets/{id}",
			OperationID:         "getPet",
			Summary:             "Get pet",
			Tags:                []string{"pets"},
			AuthRequired:        true,
			SecuritySchemes:     []string{"bearerAuth"},
			Parameters:          []apispec.Parameter{{Name: "id", In: "path", Required: true, Type: "string"}},
			RequestContentTypes: []string{},
		},
		{Method: "POST", Path: "/pets", Deprecated: true},
	}
	first, err := db.SaveAPISpecInventory(validInventory(proj.ID, "openapi.yaml", firstOps...))
	if err != nil {
		t.Fatal(err)
	}
	if first.ID == "" || first.ProjectID != proj.ID || first.OperationCount != 2 {
		t.Fatalf("first = %+v", first)
	}
	if len(first.Operations) != 2 || first.Operations[0].OperationID != "getPet" || !first.Operations[0].AuthRequired {
		t.Fatalf("saved operations = %+v", first.Operations)
	}

	got, err := db.GetAPISpecInventory(proj.ID, first.ID)
	if err != nil || got == nil {
		t.Fatalf("GetAPISpecInventory = %+v, %v", got, err)
	}
	if got.SpecSHA256 != strings.Repeat("a", 64) || got.Format != apispec.FormatOpenAPI3 || len(got.BaseURLs) != 1 || len(got.Unresolved) != 1 {
		t.Fatalf("inventory metadata = %+v", got)
	}
	if len(got.Operations) != 2 || got.Operations[0].Key() != "GET /pets/{id}" || got.Operations[1].Key() != "POST /pets" {
		t.Fatalf("operation order = %+v", got.Operations)
	}
	if len(got.Operations[0].Parameters) != 1 || got.Operations[0].Parameters[0].In != "path" ||
		len(got.Operations[0].SecuritySchemes) != 1 || got.Operations[0].SecuritySchemes[0] != "bearerAuth" {
		t.Fatalf("operation metadata not round-tripped: %+v", got.Operations[0])
	}
	if !got.Operations[1].Deprecated || got.IngestedAt.IsZero() {
		t.Fatalf("deprecated/ingested_at not persisted: %+v", got)
	}
	if len(got.Operations[0].RequestContentTypes) != 0 {
		t.Fatalf("empty request content types did not round-trip: %#v", got.Operations[0].RequestContentTypes)
	}

	// Cross-project reads/listings see nothing.
	if cross, err := db.GetAPISpecInventory(other.ID, first.ID); err != nil || cross != nil {
		t.Fatalf("cross-project get = %+v, %v", cross, err)
	}
	if listed, err := db.ListAPISpecInventories(other.ID); err != nil || len(listed) != 0 {
		t.Fatalf("cross-project list = %+v, %v", listed, err)
	}

	// Re-ingesting the same source replaces metadata and operations in place
	// while preserving the inventory id.
	updated := validInventory(proj.ID, "openapi.yaml", apispec.Operation{Method: "DELETE", Path: "/pets/{id}"})
	updated.Format = apispec.FormatPostman21
	updated.SpecSHA256 = strings.Repeat("b", 64)
	updated.Title = "Payments v2"
	saved, err := db.SaveAPISpecInventory(updated)
	if err != nil {
		t.Fatal(err)
	}
	if saved.ID != first.ID {
		t.Fatalf("re-ingest changed inventory id: %s -> %s", first.ID, saved.ID)
	}
	got, err = db.GetAPISpecInventory(proj.ID, first.ID)
	if err != nil || got == nil {
		t.Fatalf("get after upsert: %+v, %v", got, err)
	}
	if got.SpecSHA256 != strings.Repeat("b", 64) || got.Format != apispec.FormatPostman21 || got.Title != "Payments v2" || got.OperationCount != 1 || len(got.Operations) != 1 || got.Operations[0].Method != "DELETE" {
		t.Fatalf("upsert did not replace inventory: %+v", got)
	}

	// A second source gets its own inventory; listing is stable by source and
	// does not load operations.
	second, err := db.SaveAPISpecInventory(validInventory(proj.ID, "admin.yaml", apispec.Operation{Method: "GET", Path: "/admin"}))
	if err != nil {
		t.Fatal(err)
	}
	if second.ID == first.ID {
		t.Fatal("distinct source reused inventory id")
	}
	listed, err := db.ListAPISpecInventories(proj.ID)
	if err != nil || len(listed) != 2 {
		t.Fatalf("list = %+v, %v", listed, err)
	}
	if listed[0].Source != "admin.yaml" || listed[1].Source != "openapi.yaml" {
		t.Fatalf("inventory order = %s, %s", listed[0].Source, listed[1].Source)
	}
	if listed[1].Format != apispec.FormatPostman21 {
		t.Fatalf("listed inventory format = %q, want %q", listed[1].Format, apispec.FormatPostman21)
	}
	if len(listed[0].Operations) != 0 || len(listed[1].Operations) != 0 {
		t.Fatal("list inventories should not load operations")
	}

	// Missing inventory is (nil, nil); blank inputs error.
	if missing, err := db.GetAPISpecInventory(proj.ID, "nope"); err != nil || missing != nil {
		t.Fatalf("missing inventory = %+v, %v", missing, err)
	}
	if _, err := db.GetAPISpecInventory("", first.ID); err == nil {
		t.Fatal("blank project id accepted")
	}
	if _, err := db.GetAPISpecInventory(proj.ID, ""); err == nil {
		t.Fatal("blank inventory id accepted")
	}

	if err := db.DeleteProject(proj.ID); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"api_spec_inventories", "api_spec_operations"} {
		var count int
		if err := db.QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&count); err != nil {
			t.Fatalf("count %s: %v", table, err)
		}
		if count != 0 {
			t.Fatalf("%s left %d row(s) after project delete", table, count)
		}
	}
}

func TestAPISpecInventorySaveValidation(t *testing.T) {
	db := newCoverageTestDB(t)
	proj, err := db.CreateProject(&Project{Name: "Validation"})
	if err != nil {
		t.Fatal(err)
	}
	base := func() *apispec.Inventory {
		return validInventory(proj.ID, "api.yaml", apispec.Operation{Method: "GET", Path: "/ok"})
	}

	if _, err := db.SaveAPISpecInventory(nil); err == nil {
		t.Fatal("nil inventory accepted")
	}
	cases := []struct {
		name   string
		mutate func(*apispec.Inventory)
		want   string
	}{
		{"blank project", func(inv *apispec.Inventory) { inv.ProjectID = " " }, "project id"},
		{"blank source kind", func(inv *apispec.Inventory) { inv.SourceKind = "" }, "source kind"},
		{"blank source", func(inv *apispec.Inventory) { inv.Source = " " }, "source is required"},
		{"bad format", func(inv *apispec.Inventory) { inv.Format = "raml" }, "format"},
		{"long source", func(inv *apispec.Inventory) { inv.Source = strings.Repeat("s", maxAPISpecSourceRunes+1) }, "too long"},
		{"bad sha length", func(inv *apispec.Inventory) { inv.SpecSHA256 = "abc" }, "64 hex"},
		{"bad sha hex", func(inv *apispec.Inventory) { inv.SpecSHA256 = strings.Repeat("z", 64) }, "valid hex"},
		{"bad method", func(inv *apispec.Inventory) {
			inv.Operations = []apispec.Operation{{Method: "CONNECT", Path: "/x"}}
		}, "unsupported method"},
		{"relative path", func(inv *apispec.Inventory) {
			inv.Operations = []apispec.Operation{{Method: "GET", Path: "x"}}
		}, "must start with /"},
		{"duplicate operation", func(inv *apispec.Inventory) {
			inv.Operations = []apispec.Operation{{Method: "GET", Path: "/x"}, {Method: "get", Path: " /x "}}
		}, "duplicate api operation"},
		{"count mismatch", func(inv *apispec.Inventory) { inv.OperationCount = 9 }, "does not match"},
	}
	for _, tc := range cases {
		inv := base()
		tc.mutate(inv)
		if _, err := db.SaveAPISpecInventory(inv); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: err = %v, want substring %q", tc.name, err, tc.want)
		}
	}
}

func TestAPISpecInventoryFormatMigrationFromLegacySchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy-api-inventory.db")
	db, err := NewDB(path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`ALTER TABLE api_spec_inventories DROP COLUMN format`); err != nil {
		_ = db.Close()
		t.Fatalf("drop format column: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := NewDB(path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	var count int
	if err := reopened.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('api_spec_inventories') WHERE name = 'format'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("format column present = %d, want 1 after reopening a legacy database", count)
	}
	proj, err := reopened.CreateProject(&Project{Name: "Migrated"})
	if err != nil {
		t.Fatal(err)
	}
	inv := validInventory(proj.ID, "collection.postman_collection.json", apispec.Operation{Method: "GET", Path: "/pets"})
	inv.Format = apispec.FormatPostman21
	saved, err := reopened.SaveAPISpecInventory(inv)
	if err != nil {
		t.Fatal(err)
	}
	got, err := reopened.GetAPISpecInventory(proj.ID, saved.ID)
	if err != nil || got == nil || got.Format != apispec.FormatPostman21 {
		t.Fatalf("migrated inventory = %+v, %v", got, err)
	}
}
