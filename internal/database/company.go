package database

import (
	"database/sql"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
)

const (
	maxCompanyNameRunes        = 200
	maxCompanySlugRunes        = 100
	maxCompanyDescriptionRunes = 4000
)

var companySlugPattern = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)

// Company is a cross-task grouping of projects. Company membership is an
// organizational and RBAC resource: being assigned to a company never grants
// access to the projects attached to it.
type Company struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	Slug         string    `json:"slug"`
	Description  string    `json:"description,omitempty"`
	ProjectCount int       `json:"project_count"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// CompanyOverviewAccess carries the independent access scopes used to compute
// a company overview. Each included resource type is filtered through its own
// existing RBAC access rules; a resource type whose permission the caller does
// not hold is omitted (Include*=false) rather than queried unrestricted.
type CompanyOverviewAccess struct {
	IncludeProjects        bool
	IncludeAssets          bool
	IncludeVulnerabilities bool
	ProjectAccess          RBACListAccess
	AssetAccess            RBACListAccess
	VulnerabilityAccess    RBACListAccess
	// ProjectID optionally narrows the entire overview to one project. It is
	// used by conversation-bound agent tooling so a company overview cannot
	// widen a conversation's hard project boundary.
	ProjectID string
}

// CompanyOverview is the cross-task summary for one company. Every count and
// list is scoped to resources the caller can independently access.
type CompanyOverview struct {
	Company                   *Company       `json:"company"`
	ProjectCount              int            `json:"project_count"`
	AssetCount                int            `json:"asset_count"`
	VulnerabilityCount        int            `json:"vulnerability_count"`
	VulnerabilitiesBySeverity map[string]int `json:"vulnerabilities_by_severity"`
	VulnerabilitiesByStatus   map[string]int `json:"vulnerabilities_by_status"`
	AssetsByRisk              map[string]int `json:"assets_by_risk"`
	Projects                  []*Project     `json:"projects"`
	GeneratedAt               time.Time      `json:"generated_at"`
}

// NormalizeCompanySlug normalizes and validates a company slug.
func NormalizeCompanySlug(raw string) (string, error) {
	slug := strings.ToLower(strings.TrimSpace(raw))
	if slug == "" {
		return "", fmt.Errorf("company slug cannot be empty")
	}
	if len([]rune(slug)) > maxCompanySlugRunes {
		return "", fmt.Errorf("company slug cannot exceed %d characters", maxCompanySlugRunes)
	}
	if !companySlugPattern.MatchString(slug) {
		return "", fmt.Errorf("company slug must contain only lowercase letters, digits and single hyphens, and cannot start or end with a hyphen")
	}
	return slug, nil
}

// DeriveCompanySlug builds a slug from a display name. Returns an empty string
// when the name has no ASCII alphanumeric content; callers must then supply a
// slug explicitly.
func DeriveCompanySlug(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	var b strings.Builder
	lastDash := false
	for _, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			lastDash = false
			continue
		}
		if !lastDash && b.Len() > 0 {
			b.WriteByte('-')
			lastDash = true
		}
	}
	slug := strings.Trim(b.String(), "-")
	if len(slug) > maxCompanySlugRunes {
		slug = strings.TrimRight(slug[:maxCompanySlugRunes], "-")
	}
	return slug
}

func normalizeCompany(c *Company) error {
	if c == nil {
		return fmt.Errorf("company cannot be nil")
	}
	c.Name = strings.TrimSpace(c.Name)
	if c.Name == "" {
		return fmt.Errorf("company name cannot be empty")
	}
	if len([]rune(c.Name)) > maxCompanyNameRunes {
		return fmt.Errorf("company name cannot exceed %d characters", maxCompanyNameRunes)
	}
	if len([]rune(c.Description)) > maxCompanyDescriptionRunes {
		return fmt.Errorf("company description cannot exceed %d characters", maxCompanyDescriptionRunes)
	}
	rawSlug := strings.TrimSpace(c.Slug)
	if rawSlug == "" {
		rawSlug = DeriveCompanySlug(c.Name)
		if rawSlug == "" {
			return fmt.Errorf("company slug cannot be derived from the name; provide an explicit slug")
		}
	}
	slug, err := NormalizeCompanySlug(rawSlug)
	if err != nil {
		return err
	}
	c.Slug = slug
	return nil
}

func companyAccessDenied(access RBACListAccess) bool {
	return access.Scope != RBACScopeAll && strings.TrimSpace(access.UserID) == ""
}

func appendCompanyAccessFilter(query string, args []interface{}, userID, scope string) (string, []interface{}) {
	userID = strings.TrimSpace(userID)
	if scope == RBACScopeAll {
		return query, args
	}
	if userID == "" {
		return query + " AND 1=0", args
	}
	query += ` AND (c.owner_user_id = ? OR EXISTS (
		SELECT 1 FROM rbac_resource_assignments ra
		WHERE ra.user_id = ? AND ra.resource_type = 'company' AND ra.resource_id = c.id
	))`
	args = append(args, userID, userID)
	return query, args
}

func appendCompanySearchFilter(query string, args []interface{}, search string) (string, []interface{}) {
	if pattern := projectListSearchPattern(search); pattern != "" {
		query += ` AND (LOWER(c.name) LIKE LOWER(?) ESCAPE '\' OR LOWER(c.slug) LIKE LOWER(?) ESCAPE '\' OR LOWER(COALESCE(c.description,'')) LIKE LOWER(?) ESCAPE '\' OR LOWER(c.id) LIKE LOWER(?) ESCAPE '\')`
		args = append(args, pattern, pattern, pattern, pattern)
	}
	return query, args
}

func scanCompany(scanner interface{ Scan(...interface{}) error }) (*Company, error) {
	var c Company
	var createdAt, updatedAt string
	if err := scanner.Scan(&c.ID, &c.Name, &c.Slug, &c.Description, &c.ProjectCount, &createdAt, &updatedAt); err != nil {
		return nil, err
	}
	c.CreatedAt = parseDBTime(createdAt)
	c.UpdatedAt = parseDBTime(updatedAt)
	return &c, nil
}

// companySelectColumns deliberately does not embed a raw project count: a
// count of every attached project would leak the existence of projects the
// caller cannot access. Callers fill ProjectCount with the accessible count.
const companySelectColumns = `c.id, c.name, c.slug, COALESCE(c.description,''),
	0,
	c.created_at, c.updated_at`

// CreateCompany validates and inserts a company.
func (db *DB) CreateCompany(company *Company) (*Company, error) {
	if err := normalizeCompany(company); err != nil {
		return nil, err
	}
	if company.ID == "" {
		company.ID = uuid.New().String()
	}
	now := time.Now()
	if company.CreatedAt.IsZero() {
		company.CreatedAt = now
	}
	company.UpdatedAt = now
	company.ProjectCount = 0

	var existingID string
	err := db.QueryRow(`SELECT id FROM companies WHERE slug = ?`, company.Slug).Scan(&existingID)
	if err == nil {
		return nil, fmt.Errorf("company slug already exists")
	}
	if err != sql.ErrNoRows {
		return nil, fmt.Errorf("check company slug failed: %w", err)
	}

	_, err = db.Exec(
		`INSERT INTO companies (id, name, slug, description, owner_user_id, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		company.ID, company.Name, company.Slug, company.Description, nil, company.CreatedAt, company.UpdatedAt,
	)
	if err != nil {
		return nil, fmt.Errorf("create company failed: %w", err)
	}
	return company, nil
}

// GetCompany retrieves a company by ID.
func (db *DB) GetCompany(id string) (*Company, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, fmt.Errorf("company not found")
	}
	c, err := scanCompany(db.QueryRow(
		`SELECT `+companySelectColumns+` FROM companies c WHERE c.id = ?`, id,
	))
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, fmt.Errorf("company not found")
		}
		return nil, fmt.Errorf("get company failed: %w", err)
	}
	return c, nil
}

// GetCompanyBySlug retrieves a company by normalized slug.
func (db *DB) GetCompanyBySlug(slug string) (*Company, error) {
	normalized, err := NormalizeCompanySlug(slug)
	if err != nil {
		return nil, fmt.Errorf("company not found")
	}
	c, err := scanCompany(db.QueryRow(
		`SELECT `+companySelectColumns+` FROM companies c WHERE c.slug = ?`, normalized,
	))
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, fmt.Errorf("company not found")
		}
		return nil, fmt.Errorf("get company failed: %w", err)
	}
	return c, nil
}

// CountCompaniesForAccess counts companies visible to the caller.
func (db *DB) CountCompaniesForAccess(search, userID, scope string) (int, error) {
	query := `SELECT COUNT(*) FROM companies c WHERE 1=1`
	args := []interface{}{}
	query, args = appendCompanySearchFilter(query, args, search)
	query, args = appendCompanyAccessFilter(query, args, userID, scope)
	var count int
	if err := db.QueryRow(query, args...).Scan(&count); err != nil {
		return 0, fmt.Errorf("count companies failed: %w", err)
	}
	return count, nil
}

// ListCompaniesForAccess lists companies visible to the caller.
func (db *DB) ListCompaniesForAccess(search string, limit, offset int, userID, scope string) ([]*Company, error) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}
	if offset < 0 {
		offset = 0
	}
	query := `SELECT ` + companySelectColumns + ` FROM companies c WHERE 1=1`
	args := []interface{}{}
	query, args = appendCompanySearchFilter(query, args, search)
	query, args = appendCompanyAccessFilter(query, args, userID, scope)
	query += ` ORDER BY c.name COLLATE NOCASE ASC, c.id ASC LIMIT ? OFFSET ?`
	args = append(args, limit, offset)
	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("list companies failed: %w", err)
	}
	defer rows.Close()
	out := make([]*Company, 0)
	for rows.Next() {
		c, err := scanCompany(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ListCompanies lists every company (offline/CLI and global operations).
func (db *DB) ListCompanies(search string, limit, offset int) ([]*Company, error) {
	return db.ListCompaniesForAccess(search, limit, offset, "", RBACScopeAll)
}

// UpdateCompany updates mutable company fields. The slug is unique.
func (db *DB) UpdateCompany(company *Company) error {
	if err := normalizeCompany(company); err != nil {
		return err
	}
	var existingID string
	err := db.QueryRow(`SELECT id FROM companies WHERE slug = ? AND id <> ?`, company.Slug, company.ID).Scan(&existingID)
	if err == nil {
		return fmt.Errorf("company slug already exists")
	}
	if err != sql.ErrNoRows {
		return fmt.Errorf("check company slug failed: %w", err)
	}
	company.UpdatedAt = time.Now()
	res, err := db.Exec(
		`UPDATE companies SET name = ?, slug = ?, description = ?, updated_at = ? WHERE id = ?`,
		company.Name, company.Slug, company.Description, company.UpdatedAt, company.ID,
	)
	if err != nil {
		return fmt.Errorf("update company failed: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("company not found")
	}
	return nil
}

// DeleteCompany deletes a company. Attached projects are detached (via the
// company_projects cascade) but the projects and their resources are retained.
func (db *DB) DeleteCompany(id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return fmt.Errorf("company not found")
	}
	if _, err := db.GetCompany(id); err != nil {
		return err
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`DELETE FROM company_projects WHERE company_id = ?`, id); err != nil {
		return fmt.Errorf("detach company projects failed: %w", err)
	}
	if _, err := tx.Exec(`DELETE FROM companies WHERE id = ?`, id); err != nil {
		return fmt.Errorf("delete company failed: %w", err)
	}
	return tx.Commit()
}

// AttachProjectToCompany attaches a project to a company. A project can belong
// to at most one company; re-attaching to the same company is idempotent and
// reports attached=false.
func (db *DB) AttachProjectToCompany(companyID, projectID string) (bool, error) {
	companyID = strings.TrimSpace(companyID)
	projectID = strings.TrimSpace(projectID)
	if companyID == "" || projectID == "" {
		return false, fmt.Errorf("company_id and project_id are required")
	}
	if _, err := db.GetCompany(companyID); err != nil {
		return false, err
	}
	if _, err := db.GetProject(projectID); err != nil {
		return false, fmt.Errorf("project not found")
	}

	var existingCompany string
	err := db.QueryRow(`SELECT company_id FROM company_projects WHERE project_id = ?`, projectID).Scan(&existingCompany)
	if err == nil {
		if strings.TrimSpace(existingCompany) == companyID {
			return false, nil
		}
		return false, fmt.Errorf("project is already attached to another company")
	}
	if err != sql.ErrNoRows {
		return false, fmt.Errorf("check project company membership failed: %w", err)
	}

	now := time.Now()
	tx, err := db.Begin()
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`INSERT INTO company_projects (company_id, project_id, added_at) VALUES (?, ?, ?)`, companyID, projectID, now); err != nil {
		return false, fmt.Errorf("attach project to company failed: %w", err)
	}
	if _, err := tx.Exec(`UPDATE companies SET updated_at = ? WHERE id = ?`, now, companyID); err != nil {
		return false, fmt.Errorf("touch company failed: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

// DetachProjectFromCompany removes a project from a company. It is idempotent
// and reports whether a membership row was removed.
func (db *DB) DetachProjectFromCompany(companyID, projectID string) (bool, error) {
	companyID = strings.TrimSpace(companyID)
	projectID = strings.TrimSpace(projectID)
	if companyID == "" || projectID == "" {
		return false, fmt.Errorf("company_id and project_id are required")
	}
	if _, err := db.GetCompany(companyID); err != nil {
		return false, err
	}
	res, err := db.Exec(`DELETE FROM company_projects WHERE company_id = ? AND project_id = ?`, companyID, projectID)
	if err != nil {
		return false, fmt.Errorf("detach project from company failed: %w", err)
	}
	affected, _ := res.RowsAffected()
	if affected > 0 {
		_, _ = db.Exec(`UPDATE companies SET updated_at = ? WHERE id = ?`, time.Now(), companyID)
	}
	return affected > 0, nil
}

// CompanyForProject returns the company ID a project is attached to, or an
// empty string when the project is not attached.
func (db *DB) CompanyForProject(projectID string) (string, error) {
	var companyID string
	err := db.QueryRow(`SELECT company_id FROM company_projects WHERE project_id = ?`, strings.TrimSpace(projectID)).Scan(&companyID)
	if err == sql.ErrNoRows {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("resolve project company failed: %w", err)
	}
	return strings.TrimSpace(companyID), nil
}

// ListCompanyProjectIDs returns every project ID attached to a company.
func (db *DB) ListCompanyProjectIDs(companyID string) ([]string, error) {
	rows, err := db.Query(`SELECT project_id FROM company_projects WHERE company_id = ? ORDER BY added_at ASC, project_id ASC`, strings.TrimSpace(companyID))
	if err != nil {
		return nil, fmt.Errorf("list company project ids failed: %w", err)
	}
	defer rows.Close()
	ids := make([]string, 0)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// CountCompanyProjectsForAccess counts attached projects visible to the caller.
func (db *DB) CountCompanyProjectsForAccess(companyID, status, search string, access RBACListAccess) (int, error) {
	return db.countCompanyProjectsForAccess(companyID, status, search, "", access)
}

func (db *DB) countCompanyProjectsForAccess(companyID, status, search, restrictProjectID string, access RBACListAccess) (int, error) {
	if companyAccessDenied(access) {
		return 0, nil
	}
	query := `SELECT COUNT(*) FROM projects WHERE id IN (SELECT project_id FROM company_projects WHERE company_id = ?)`
	args := []interface{}{strings.TrimSpace(companyID)}
	if restrictProjectID = strings.TrimSpace(restrictProjectID); restrictProjectID != "" {
		query += ` AND id = ?`
		args = append(args, restrictProjectID)
	}
	query, args = appendProjectListFilters(query, args, status, search)
	query, args = appendProjectAccessFilter(query, args, access.UserID, access.Scope)
	var count int
	if err := db.QueryRow(query, args...).Scan(&count); err != nil {
		return 0, fmt.Errorf("count company projects failed: %w", err)
	}
	return count, nil
}

// ListCompanyProjectsForAccess lists attached projects visible to the caller.
// Company assignment alone never widens project access: the project access
// filter is applied on top of the company membership join.
func (db *DB) ListCompanyProjectsForAccess(companyID, status, search string, limit, offset int, access RBACListAccess) ([]*Project, error) {
	return db.listCompanyProjectsForAccess(companyID, status, search, "", limit, offset, access)
}

func (db *DB) listCompanyProjectsForAccess(companyID, status, search, restrictProjectID string, limit, offset int, access RBACListAccess) ([]*Project, error) {
	if companyAccessDenied(access) {
		return []*Project{}, nil
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}
	if offset < 0 {
		offset = 0
	}
	query := `SELECT id, name, COALESCE(description,''), COALESCE(scope_json,''), status, pinned, created_at, updated_at
		FROM projects WHERE id IN (SELECT project_id FROM company_projects WHERE company_id = ?)`
	args := []interface{}{strings.TrimSpace(companyID)}
	if restrictProjectID = strings.TrimSpace(restrictProjectID); restrictProjectID != "" {
		query += ` AND id = ?`
		args = append(args, restrictProjectID)
	}
	query, args = appendProjectListFilters(query, args, status, search)
	query, args = appendProjectAccessFilter(query, args, access.UserID, access.Scope)
	query += ` ORDER BY pinned DESC, updated_at DESC, id ASC LIMIT ? OFFSET ?`
	args = append(args, limit, offset)
	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("list company projects failed: %w", err)
	}
	defer rows.Close()
	out := make([]*Project, 0)
	for rows.Next() {
		var p Project
		var pinned int
		var createdAt, updatedAt string
		if err := rows.Scan(&p.ID, &p.Name, &p.Description, &p.ScopeJSON, &p.Status, &pinned, &createdAt, &updatedAt); err != nil {
			return nil, err
		}
		p.Pinned = pinned != 0
		p.CreatedAt = parseDBTime(createdAt)
		p.UpdatedAt = parseDBTime(updatedAt)
		out = append(out, &p)
	}
	return out, rows.Err()
}

// GetCompanyOverviewForAccess aggregates the accessible subset of a company's
// projects, assets and vulnerabilities. Resource types the caller cannot read
// are reported as zero/empty, never queried with an empty (unrestricted) access.
func (db *DB) GetCompanyOverviewForAccess(companyID string, access CompanyOverviewAccess, projectLimit int) (*CompanyOverview, error) {
	company, err := db.GetCompany(companyID)
	if err != nil {
		return nil, err
	}
	if projectLimit <= 0 {
		projectLimit = 20
	}
	if projectLimit > 100 {
		projectLimit = 100
	}
	out := &CompanyOverview{
		Company:                   company,
		VulnerabilitiesBySeverity: map[string]int{},
		VulnerabilitiesByStatus:   map[string]int{},
		AssetsByRisk:              map[string]int{},
		Projects:                  []*Project{},
		GeneratedAt:               time.Now().UTC(),
	}
	companyID = strings.TrimSpace(company.ID)

	restrictedProjectID := strings.TrimSpace(access.ProjectID)

	if access.IncludeProjects && !companyAccessDenied(access.ProjectAccess) {
		count, err := db.countCompanyProjectsForAccess(companyID, "", "", restrictedProjectID, access.ProjectAccess)
		if err != nil {
			return nil, err
		}
		out.ProjectCount = count
		out.Company.ProjectCount = count
		projects, err := db.listCompanyProjectsForAccess(companyID, "", "", restrictedProjectID, projectLimit, 0, access.ProjectAccess)
		if err != nil {
			return nil, err
		}
		out.Projects = projects
	}

	if access.IncludeAssets && !companyAccessDenied(access.AssetAccess) {
		where := ` WHERE assets.project_id IN (SELECT project_id FROM company_projects WHERE company_id = ?)`
		args := []interface{}{companyID}
		if restrictedProjectID != "" {
			where += ` AND assets.project_id = ?`
			args = append(args, restrictedProjectID)
		}
		where, args = appendAssetAccess(where, args, access.AssetAccess, "assets")
		if err := db.QueryRow(`SELECT COUNT(*) FROM assets`+where, args...).Scan(&out.AssetCount); err != nil {
			return nil, fmt.Errorf("count company assets failed: %w", err)
		}
		rows, err := db.Query(`SELECT COALESCE(NULLIF(assets.risk_level,''),'unassessed'), COUNT(*) FROM assets`+where+` GROUP BY 1`, args...)
		if err != nil {
			return nil, fmt.Errorf("group company assets failed: %w", err)
		}
		for rows.Next() {
			var level string
			var count int
			if err := rows.Scan(&level, &count); err != nil {
				_ = rows.Close()
				return nil, err
			}
			if strings.TrimSpace(level) == "" {
				level = "unassessed"
			}
			out.AssetsByRisk[strings.ToLower(level)] = count
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return nil, err
		}
		_ = rows.Close()
	}

	if access.IncludeVulnerabilities && !companyAccessDenied(access.VulnerabilityAccess) {
		where := ` WHERE project_id IN (SELECT project_id FROM company_projects WHERE company_id = ?)`
		args := []interface{}{companyID}
		if restrictedProjectID != "" {
			where += ` AND project_id = ?`
			args = append(args, restrictedProjectID)
		}
		where, args = appendVulnerabilityAccessFilter(where, args, access.VulnerabilityAccess)
		if err := db.QueryRow(`SELECT COUNT(*) FROM vulnerabilities`+where, args...).Scan(&out.VulnerabilityCount); err != nil {
			return nil, fmt.Errorf("count company vulnerabilities failed: %w", err)
		}
		rows, err := db.Query(`SELECT severity, COUNT(*) FROM vulnerabilities`+where+` GROUP BY severity`, args...)
		if err != nil {
			return nil, fmt.Errorf("group company vulnerabilities by severity failed: %w", err)
		}
		for rows.Next() {
			var severity string
			var count int
			if err := rows.Scan(&severity, &count); err != nil {
				_ = rows.Close()
				return nil, err
			}
			severity = strings.ToLower(strings.TrimSpace(severity))
			if severity == "" {
				severity = "unknown"
			}
			out.VulnerabilitiesBySeverity[severity] = count
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return nil, err
		}
		_ = rows.Close()

		rows, err = db.Query(`SELECT status, COUNT(*) FROM vulnerabilities`+where+` GROUP BY status`, args...)
		if err != nil {
			return nil, fmt.Errorf("group company vulnerabilities by status failed: %w", err)
		}
		for rows.Next() {
			var status string
			var count int
			if err := rows.Scan(&status, &count); err != nil {
				_ = rows.Close()
				return nil, err
			}
			status = strings.ToLower(strings.TrimSpace(status))
			if status == "" {
				status = "unknown"
			}
			out.VulnerabilitiesByStatus[status] = count
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return nil, err
		}
		_ = rows.Close()
	}

	return out, nil
}
