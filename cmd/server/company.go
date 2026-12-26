package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"go.uber.org/zap"

	"kestrel/internal/clierr"
	"kestrel/internal/companysync"
	"kestrel/internal/config"
	"kestrel/internal/database"
	"kestrel/internal/inventoryconnector"
)

// companyCommandOptions carries the parsed `kestrel company` invocation.
type companyCommandOptions struct {
	Action      string
	Args        []string
	Name        string
	Slug        string
	Description string
	File        string
	Connector   string
	Query       string
	Limit       int
	JSON        bool
}

// withCompanyDB opens the configured datastore, runs fn, and closes it.
func withCompanyDB(cfg *config.Config, fn func(*database.DB) error) error {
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
	return fn(db)
}

func writeCompanyJSON(out io.Writer, value interface{}) error {
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(value)
}

func resolveCompanyRef(db *database.DB, ref string) (*database.Company, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return nil, clierr.New(clierr.CodeUsage, "company reference (ID or slug) is required")
	}
	company, err := db.GetCompany(ref)
	if err == nil {
		return company, nil
	}
	if !strings.Contains(strings.ToLower(err.Error()), "not found") {
		return nil, clierr.Wrap(clierr.CodeDatabase, err)
	}
	if _, slugErr := database.NormalizeCompanySlug(ref); slugErr == nil {
		if company, err := db.GetCompanyBySlug(ref); err == nil {
			return company, nil
		}
	}
	return nil, clierr.New(clierr.CodeNotFound, fmt.Sprintf("company not found: %s", ref))
}

// runCompanyCommand dispatches the `company` sub-actions. Every action works
// offline against the configured SQLite database. Inventory sync is opt-in and
// fails closed while companies.inventory_sync_enabled is false.
func runCompanyCommand(out io.Writer, opts companyCommandOptions, cfg *config.Config) error {
	action := strings.ToLower(strings.TrimSpace(opts.Action))
	if action == "" {
		action = "list"
	}
	if cfg == nil {
		return clierr.Wrap(clierr.CodeConfig, errors.New("no configuration available"))
	}
	switch action {
	case "list", "ls":
		return withCompanyDB(cfg, func(db *database.DB) error {
			return runCompanyList(out, db, opts)
		})
	case "create", "add":
		return withCompanyDB(cfg, func(db *database.DB) error {
			return runCompanyCreate(out, db, opts)
		})
	case "show", "get":
		return withCompanyDB(cfg, func(db *database.DB) error {
			return runCompanyShow(out, db, opts)
		})
	case "update", "set":
		return withCompanyDB(cfg, func(db *database.DB) error {
			return runCompanyUpdate(out, db, opts)
		})
	case "delete", "rm", "remove":
		return withCompanyDB(cfg, func(db *database.DB) error {
			return runCompanyDelete(out, db, opts)
		})
	case "attach":
		return withCompanyDB(cfg, func(db *database.DB) error {
			return runCompanyAttach(out, db, opts)
		})
	case "detach":
		return withCompanyDB(cfg, func(db *database.DB) error {
			return runCompanyDetach(out, db, opts)
		})
	case "overview":
		return withCompanyDB(cfg, func(db *database.DB) error {
			return runCompanyOverview(out, db, opts)
		})
	case "sync":
		return withCompanyDB(cfg, func(db *database.DB) error {
			return runCompanySync(out, db, opts, cfg)
		})
	default:
		return clierr.New(clierr.CodeUsage, fmt.Sprintf("unknown company action %q (want: list, create, show, update, delete, attach, detach, overview, sync)", opts.Action))
	}
}

func runCompanyList(out io.Writer, db *database.DB, opts companyCommandOptions) error {
	limit := opts.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}
	total, err := db.CountCompaniesForAccess(opts.Query, "", database.RBACScopeAll)
	if err != nil {
		return clierr.Wrap(clierr.CodeDatabase, err)
	}
	companies, err := db.ListCompanies(opts.Query, limit, 0)
	if err != nil {
		return clierr.Wrap(clierr.CodeDatabase, err)
	}
	for _, c := range companies {
		projects, _ := db.ListCompanyProjectIDs(c.ID)
		c.ProjectCount = len(projects)
	}
	if opts.JSON {
		return writeCompanyJSON(out, map[string]interface{}{
			"companies": companies,
			"total":     total,
		})
	}
	if len(companies) == 0 {
		fmt.Fprintln(out, "No companies found.")
		return nil
	}
	fmt.Fprintf(out, "%d company(ies) (showing %d):\n", total, len(companies))
	for _, c := range companies {
		fmt.Fprintf(out, "  %s  %s  [%s]  projects=%d\n", c.ID, c.Name, c.Slug, c.ProjectCount)
	}
	return nil
}

func runCompanyCreate(out io.Writer, db *database.DB, opts companyCommandOptions) error {
	name := strings.TrimSpace(opts.Name)
	if name == "" && len(opts.Args) > 0 {
		name = strings.TrimSpace(opts.Args[0])
	}
	if name == "" {
		return clierr.New(clierr.CodeUsage, "company create requires a name")
	}
	created, err := db.CreateCompany(&database.Company{
		Name:        name,
		Slug:        opts.Slug,
		Description: opts.Description,
	})
	if err != nil {
		msg := strings.ToLower(err.Error())
		if strings.Contains(msg, "already exists") {
			return clierr.New(clierr.CodeUsage, err.Error())
		}
		return clierr.New(clierr.CodeUsage, err.Error())
	}
	if opts.JSON {
		return writeCompanyJSON(out, created)
	}
	fmt.Fprintf(out, "Created company %s (%s) id=%s\n", created.Name, created.Slug, created.ID)
	return nil
}

func runCompanyShow(out io.Writer, db *database.DB, opts companyCommandOptions) error {
	if len(opts.Args) < 1 {
		return clierr.New(clierr.CodeUsage, "company show requires a company ID or slug")
	}
	company, err := resolveCompanyRef(db, opts.Args[0])
	if err != nil {
		return err
	}
	ids, err := db.ListCompanyProjectIDs(company.ID)
	if err != nil {
		return clierr.Wrap(clierr.CodeDatabase, err)
	}
	company.ProjectCount = len(ids)
	if opts.JSON {
		return writeCompanyJSON(out, company)
	}
	fmt.Fprintf(out, "Company: %s\n", company.Name)
	fmt.Fprintf(out, "  id: %s\n", company.ID)
	fmt.Fprintf(out, "  slug: %s\n", company.Slug)
	fmt.Fprintf(out, "  projects: %d\n", company.ProjectCount)
	if strings.TrimSpace(company.Description) != "" {
		fmt.Fprintf(out, "  description: %s\n", company.Description)
	}
	return nil
}

func runCompanyUpdate(out io.Writer, db *database.DB, opts companyCommandOptions) error {
	if len(opts.Args) < 1 {
		return clierr.New(clierr.CodeUsage, "company update requires a company ID or slug")
	}
	company, err := resolveCompanyRef(db, opts.Args[0])
	if err != nil {
		return err
	}
	if strings.TrimSpace(opts.Name) != "" {
		company.Name = opts.Name
	}
	if strings.TrimSpace(opts.Slug) != "" {
		company.Slug = opts.Slug
	}
	if opts.Description != "" {
		company.Description = opts.Description
	}
	if err := db.UpdateCompany(company); err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "not found") {
			return clierr.New(clierr.CodeNotFound, err.Error())
		}
		return clierr.New(clierr.CodeUsage, err.Error())
	}
	updated, err := db.GetCompany(company.ID)
	if err != nil {
		return clierr.Wrap(clierr.CodeDatabase, err)
	}
	if opts.JSON {
		return writeCompanyJSON(out, updated)
	}
	fmt.Fprintf(out, "Updated company %s (%s)\n", updated.Name, updated.Slug)
	return nil
}

func runCompanyDelete(out io.Writer, db *database.DB, opts companyCommandOptions) error {
	if len(opts.Args) < 1 {
		return clierr.New(clierr.CodeUsage, "company delete requires a company ID or slug")
	}
	company, err := resolveCompanyRef(db, opts.Args[0])
	if err != nil {
		return err
	}
	if err := db.DeleteCompany(company.ID); err != nil {
		return clierr.Wrap(clierr.CodeDatabase, err)
	}
	if opts.JSON {
		return writeCompanyJSON(out, map[string]interface{}{"deleted": true, "company_id": company.ID})
	}
	fmt.Fprintf(out, "Deleted company %s (%s); attached projects were detached, not deleted.\n", company.Name, company.ID)
	return nil
}

func runCompanyAttach(out io.Writer, db *database.DB, opts companyCommandOptions) error {
	if len(opts.Args) < 2 {
		return clierr.New(clierr.CodeUsage, "company attach requires <company-id-or-slug> <project-id>")
	}
	company, err := resolveCompanyRef(db, opts.Args[0])
	if err != nil {
		return err
	}
	projectID := strings.TrimSpace(opts.Args[1])
	if _, err := db.GetProject(projectID); err != nil {
		return clierr.New(clierr.CodeNotFound, fmt.Sprintf("project not found: %s", projectID))
	}
	attached, err := db.AttachProjectToCompany(company.ID, projectID)
	if err != nil {
		msg := strings.ToLower(err.Error())
		if strings.Contains(msg, "already attached") {
			return clierr.New(clierr.CodeUsage, err.Error())
		}
		return clierr.Wrap(clierr.CodeDatabase, err)
	}
	if opts.JSON {
		return writeCompanyJSON(out, map[string]interface{}{
			"company_id": company.ID,
			"project_id": projectID,
			"attached":   attached,
		})
	}
	if attached {
		fmt.Fprintf(out, "Attached project %s to company %s.\n", projectID, company.ID)
	} else {
		fmt.Fprintf(out, "Project %s is already attached to company %s.\n", projectID, company.ID)
	}
	return nil
}

func runCompanyDetach(out io.Writer, db *database.DB, opts companyCommandOptions) error {
	if len(opts.Args) < 2 {
		return clierr.New(clierr.CodeUsage, "company detach requires <company-id-or-slug> <project-id>")
	}
	company, err := resolveCompanyRef(db, opts.Args[0])
	if err != nil {
		return err
	}
	projectID := strings.TrimSpace(opts.Args[1])
	detached, err := db.DetachProjectFromCompany(company.ID, projectID)
	if err != nil {
		return clierr.Wrap(clierr.CodeDatabase, err)
	}
	if opts.JSON {
		return writeCompanyJSON(out, map[string]interface{}{
			"company_id": company.ID,
			"project_id": projectID,
			"detached":   detached,
		})
	}
	if detached {
		fmt.Fprintf(out, "Detached project %s from company %s.\n", projectID, company.ID)
	} else {
		fmt.Fprintf(out, "Project %s was not attached to company %s.\n", projectID, company.ID)
	}
	return nil
}

func runCompanyOverview(out io.Writer, db *database.DB, opts companyCommandOptions) error {
	if len(opts.Args) < 1 {
		return clierr.New(clierr.CodeUsage, "company overview requires a company ID or slug")
	}
	company, err := resolveCompanyRef(db, opts.Args[0])
	if err != nil {
		return err
	}
	overview, err := db.GetCompanyOverviewForAccess(company.ID, database.CompanyOverviewAccess{
		IncludeProjects:        true,
		IncludeAssets:          true,
		IncludeVulnerabilities: true,
		ProjectAccess:          database.RBACListAccess{Scope: database.RBACScopeAll},
		AssetAccess:            database.RBACListAccess{Scope: database.RBACScopeAll},
		VulnerabilityAccess:    database.RBACListAccess{Scope: database.RBACScopeAll},
	}, 20)
	if err != nil {
		return clierr.Wrap(clierr.CodeDatabase, err)
	}
	if opts.JSON {
		return writeCompanyJSON(out, overview)
	}
	fmt.Fprintf(out, "Company overview: %s (%s)\n", company.Name, company.ID)
	fmt.Fprintf(out, "  projects: %d\n", overview.ProjectCount)
	fmt.Fprintf(out, "  assets: %d\n", overview.AssetCount)
	fmt.Fprintf(out, "  vulnerabilities: %d\n", overview.VulnerabilityCount)
	for _, p := range overview.Projects {
		fmt.Fprintf(out, "  project %s  %s\n", p.ID, p.Name)
	}
	return nil
}

func runCompanySync(out io.Writer, db *database.DB, opts companyCommandOptions, cfg *config.Config) error {
	if len(opts.Args) < 1 {
		return clierr.New(clierr.CodeUsage, "company sync requires a company ID or slug")
	}
	if !cfg.Companies.InventorySyncEnabled {
		return clierr.New(clierr.CodeConfig, "company inventory sync is not enabled (set companies.inventory_sync_enabled: true)")
	}
	file := strings.TrimSpace(opts.File)
	connectorID := strings.TrimSpace(opts.Connector)
	if file != "" && connectorID != "" {
		return clierr.New(clierr.CodeUsage, "company sync accepts either -company-file or -company-connector, not both")
	}
	if file == "" && connectorID == "" {
		return clierr.New(clierr.CodeUsage, "company sync requires -company-file <path|-> or -company-connector <id>")
	}
	company, err := resolveCompanyRef(db, opts.Args[0])
	if err != nil {
		return err
	}

	syncOpts := companysync.Options{
		MaxBytes:    cfg.Companies.EffectiveMaxSyncBytes(),
		MaxAssets:   cfg.Companies.EffectiveMaxSyncAssets(),
		MaxProjects: cfg.Companies.EffectiveMaxSyncProjects(),
	}
	var raw []byte
	if connectorID != "" {
		if !cfg.Companies.SyncConnectors.Enabled {
			return clierr.New(clierr.CodeConfig, "company inventory sync connectors are not enabled (set companies.sync_connectors.enabled: true)")
		}
		set, err := inventoryconnector.NewConnectorSet(cfg.Companies.SyncConnectors)
		if err != nil {
			return clierr.Wrap(clierr.CodeConfig, err)
		}
		connector, err := set.Connector(connectorID)
		if err != nil {
			if errors.Is(err, inventoryconnector.ErrConnectorNotFound) {
				return clierr.New(clierr.CodeUsage, err.Error())
			}
			return clierr.Wrap(clierr.CodeConfig, err)
		}
		raw, err = connector.Fetch(context.Background())
		if err != nil {
			return clierr.Wrap(clierr.CodeRuntime, err)
		}
		syncOpts.DefaultSource = "connector:" + connector.ID()
	} else {
		var reader io.Reader
		if file == "-" {
			reader = os.Stdin
		} else {
			opened, openErr := os.Open(file)
			if openErr != nil {
				return clierr.New(clierr.CodeUsage, fmt.Sprintf("open inventory file: %v", openErr))
			}
			defer opened.Close()
			reader = opened
		}
		raw, err = companysync.ReadBounded(reader, syncOpts.MaxBytes)
		if err != nil {
			return clierr.New(clierr.CodeUsage, err.Error())
		}
	}
	inventory, err := companysync.Parse(raw, syncOpts)
	if err != nil {
		return clierr.New(clierr.CodeUsage, err.Error())
	}

	existingIDs, err := db.ListCompanyProjectIDs(company.ID)
	if err != nil {
		return clierr.Wrap(clierr.CodeDatabase, err)
	}
	targetProjects := make(map[string]struct{}, len(existingIDs)+len(inventory.ProjectIDs))
	for _, id := range existingIDs {
		targetProjects[id] = struct{}{}
	}
	for _, projectID := range inventory.ProjectIDs {
		if _, err := db.GetProject(projectID); err != nil {
			return clierr.New(clierr.CodeNotFound, fmt.Sprintf("project not found: %s", projectID))
		}
		attachedCompany, err := db.CompanyForProject(projectID)
		if err != nil {
			return clierr.Wrap(clierr.CodeDatabase, err)
		}
		if attachedCompany != "" && attachedCompany != company.ID {
			return clierr.New(clierr.CodeUsage, fmt.Sprintf("project is already attached to another company: %s", projectID))
		}
		targetProjects[projectID] = struct{}{}
	}
	for _, asset := range inventory.Assets {
		if _, ok := targetProjects[asset.ProjectID]; !ok {
			return clierr.New(clierr.CodeUsage, fmt.Sprintf("asset project is not attached to this company: %s", asset.ProjectID))
		}
	}

	attachedCount := 0
	newlyAttached := make([]string, 0, len(inventory.ProjectIDs))
	rollback := func() {
		for _, projectID := range newlyAttached {
			_, _ = db.DetachProjectFromCompany(company.ID, projectID)
		}
	}
	for _, projectID := range inventory.ProjectIDs {
		attached, err := db.AttachProjectToCompany(company.ID, projectID)
		if err != nil {
			rollback()
			return clierr.Wrap(clierr.CodeDatabase, err)
		}
		if attached {
			attachedCount++
			newlyAttached = append(newlyAttached, projectID)
		}
	}
	result := database.AssetImportResult{}
	if len(inventory.Assets) > 0 {
		result, err = db.UpsertAssets(inventory.Assets, "", true)
		if err != nil {
			// Attachments made by this invocation are speculative until the
			// asset import succeeds; undo them so a failed sync writes nothing.
			rollback()
			var validationErr *database.AssetValidationError
			if errors.As(err, &validationErr) {
				return clierr.New(clierr.CodeUsage, err.Error())
			}
			return clierr.Wrap(clierr.CodeDatabase, err)
		}
	}

	summary := map[string]interface{}{
		"company_id":        company.ID,
		"source":            inventory.Source,
		"digest":            inventory.Digest,
		"attached_projects": attachedCount,
		"asset_count":       len(inventory.Assets),
		"assets":            result,
	}
	if connectorID != "" {
		summary["connector_id"] = connectorID
	}
	if opts.JSON {
		return writeCompanyJSON(out, summary)
	}
	if connectorID != "" {
		fmt.Fprintf(out, "Synced company %s from connector %s (source %s)\n", company.ID, connectorID, inventory.Source)
	} else {
		fmt.Fprintf(out, "Synced company %s from source %s\n", company.ID, inventory.Source)
	}
	fmt.Fprintf(out, "  payload sha256: %s\n", inventory.Digest)
	fmt.Fprintf(out, "  projects attached: %d\n", attachedCount)
	fmt.Fprintf(out, "  assets: created=%d updated=%d skipped=%d\n", result.Created, result.Updated, result.Skipped)
	return nil
}
