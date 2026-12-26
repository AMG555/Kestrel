package handler

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"kestrel/internal/audit"
	"kestrel/internal/companysync"
	"kestrel/internal/database"
	"kestrel/internal/inventoryconnector"
	"kestrel/internal/security"
)

// CompanyHandler serves the cross-task company/project hierarchy. Every
// aggregate response filters each resource type through the caller's own
// permission scope; company assignment alone never grants project access.
type CompanyHandler struct {
	db     *database.DB
	logger *zap.Logger
	audit  *audit.Service

	inventorySyncEnabled bool
	maxSyncBytes         int
	maxSyncAssets        int
	maxSyncProjects      int
	connectors           *inventoryconnector.ConnectorSet
}

// NewCompanyHandler creates a company handler.
func NewCompanyHandler(db *database.DB, logger *zap.Logger) *CompanyHandler {
	return &CompanyHandler{db: db, logger: logger}
}

// SetAudit wires platform audit logging.
func (h *CompanyHandler) SetAudit(s *audit.Service) {
	if h != nil {
		h.audit = s
	}
}

// SetInventorySync configures the opt-in offline inventory sync endpoint. It
// is disabled unless explicitly enabled; bounds fall back to safe defaults.
func (h *CompanyHandler) SetInventorySync(enabled bool, maxBytes, maxAssets, maxProjects int) {
	if h == nil {
		return
	}
	h.inventorySyncEnabled = enabled
	h.maxSyncBytes = maxBytes
	h.maxSyncAssets = maxAssets
	h.maxSyncProjects = maxProjects
}

// SetInventoryConnectors configures the opt-in live inventory fetch
// connectors. A nil set leaves all connector requests fail-closed.
func (h *CompanyHandler) SetInventoryConnectors(set *inventoryconnector.ConnectorSet) {
	if h == nil {
		return
	}
	h.connectors = set
}

type createCompanyRequest struct {
	Name        string `json:"name" binding:"required"`
	Slug        string `json:"slug"`
	Description string `json:"description"`
}

type updateCompanyRequest struct {
	Name        *string `json:"name"`
	Slug        *string `json:"slug"`
	Description *string `json:"description"`
}

type attachCompanyProjectRequest struct {
	ProjectID string `json:"project_id" binding:"required"`
}

func (h *CompanyHandler) syncOptions() companysync.Options {
	maxBytes, maxAssets, maxProjects := h.maxSyncBytes, h.maxSyncAssets, h.maxSyncProjects
	if maxBytes <= 0 {
		maxBytes = 1024 * 1024
	}
	if maxAssets <= 0 {
		maxAssets = 1000
	}
	if maxProjects <= 0 {
		maxProjects = 100
	}
	return companysync.Options{MaxBytes: maxBytes, MaxAssets: maxAssets, MaxProjects: maxProjects}
}

func companyScopedAccess(session security.Session, permission string) (database.RBACListAccess, bool) {
	if !session.Permissions[permission] {
		return database.RBACListAccess{}, false
	}
	return database.RBACListAccess{UserID: session.UserID, Scope: session.ScopeFor(permission)}, true
}

func (h *CompanyHandler) requireCompanyAccess(c *gin.Context, companyID, permission string) (security.Session, bool) {
	session, ok := security.CurrentSession(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "authentication required"})
		return security.Session{}, false
	}
	if !session.Permissions[permission] {
		c.JSON(http.StatusForbidden, gin.H{"error": "insufficient permissions"})
		return security.Session{}, false
	}
	if !h.db.UserCanAccessResource(session.UserID, session.ScopeFor(permission), "company", companyID) {
		c.JSON(http.StatusForbidden, gin.H{"error": "access denied for this company"})
		return security.Session{}, false
	}
	return session, true
}

func (h *CompanyHandler) fillAccessibleProjectCount(company *database.Company, session security.Session) {
	if company == nil {
		return
	}
	company.ProjectCount = 0
	access, ok := companyScopedAccess(session, "project:read")
	if !ok {
		return
	}
	count, err := h.db.CountCompanyProjectsForAccess(company.ID, "", "", access)
	if err == nil {
		company.ProjectCount = count
	}
}

func (h *CompanyHandler) fillAccessibleProjectCounts(companies []*database.Company, session security.Session) {
	access, ok := companyScopedAccess(session, "project:read")
	if !ok {
		for _, company := range companies {
			if company != nil {
				company.ProjectCount = 0
			}
		}
		return
	}
	for _, company := range companies {
		if company == nil {
			continue
		}
		company.ProjectCount = 0
		if count, err := h.db.CountCompanyProjectsForAccess(company.ID, "", "", access); err == nil {
			company.ProjectCount = count
		}
	}
}

func companyErrorStatus(err error) int {
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "not found"):
		return http.StatusNotFound
	case strings.Contains(msg, "already exists"), strings.Contains(msg, "already attached"):
		return http.StatusConflict
	default:
		return http.StatusBadRequest
	}
}

// CreateCompany POST /api/companies.
func (h *CompanyHandler) CreateCompany(c *gin.Context) {
	session, ok := security.CurrentSession(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "authentication required"})
		return
	}
	var req createCompanyRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	created, err := h.db.CreateCompany(&database.Company{
		Name:        req.Name,
		Slug:        req.Slug,
		Description: req.Description,
	})
	if err != nil {
		c.JSON(companyErrorStatus(err), gin.H{"error": err.Error()})
		return
	}
	if err := h.db.SetResourceOwner("company", created.ID, session.UserID); err != nil {
		h.logger.Warn("set company owner failed", zap.Error(err))
	}
	if err := h.db.AssignResourceToUser(session.UserID, "company", created.ID); err != nil {
		h.logger.Warn("assign company to creator failed", zap.Error(err))
	}
	h.fillAccessibleProjectCount(created, session)
	h.audit.RecordOK(c, "company", "create_company", "create company", "company", created.ID, map[string]interface{}{
		"slug": created.Slug,
	})
	c.JSON(http.StatusOK, created)
}

// ListCompanies GET /api/companies.
func (h *CompanyHandler) ListCompanies(c *gin.Context) {
	session, ok := security.CurrentSession(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "authentication required"})
		return
	}
	search := strings.TrimSpace(c.Query("search"))
	if search == "" {
		search = strings.TrimSpace(c.Query("q"))
	}
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "50"))
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}
	offset, _ := strconv.Atoi(c.Query("offset"))
	if offset < 0 {
		offset = 0
	}
	companyAccess, hasCompanyRead := companyScopedAccess(session, "company:read")
	if !hasCompanyRead {
		c.JSON(http.StatusForbidden, gin.H{"error": "insufficient permissions"})
		return
	}
	scope := companyAccess.Scope
	total, err := h.db.CountCompaniesForAccess(search, session.UserID, scope)
	if err != nil {
		h.logger.Error("count companies failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	list, err := h.db.ListCompaniesForAccess(search, limit, offset, session.UserID, scope)
	if err != nil {
		h.logger.Error("list companies failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	h.fillAccessibleProjectCounts(list, session)
	c.JSON(http.StatusOK, gin.H{
		"companies": list,
		"total":     total,
		"limit":     limit,
		"offset":    offset,
	})
}

// GetCompany GET /api/companies/:id.
func (h *CompanyHandler) GetCompany(c *gin.Context) {
	companyID := strings.TrimSpace(c.Param("id"))
	session, ok := h.requireCompanyAccess(c, companyID, "company:read")
	if !ok {
		return
	}
	company, err := h.db.GetCompany(companyID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "company not found"})
		return
	}
	h.fillAccessibleProjectCount(company, session)
	c.JSON(http.StatusOK, company)
}

// UpdateCompany PUT /api/companies/:id.
func (h *CompanyHandler) UpdateCompany(c *gin.Context) {
	companyID := strings.TrimSpace(c.Param("id"))
	session, ok := h.requireCompanyAccess(c, companyID, "company:write")
	if !ok {
		return
	}
	company, err := h.db.GetCompany(companyID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "company not found"})
		return
	}
	var req updateCompanyRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if req.Name != nil {
		company.Name = *req.Name
	}
	if req.Slug != nil {
		company.Slug = *req.Slug
	}
	if req.Description != nil {
		company.Description = *req.Description
	}
	if err := h.db.UpdateCompany(company); err != nil {
		c.JSON(companyErrorStatus(err), gin.H{"error": err.Error()})
		return
	}
	updated, err := h.db.GetCompany(companyID)
	if err == nil {
		company = updated
	}
	h.fillAccessibleProjectCount(company, session)
	h.audit.RecordOK(c, "company", "update_company", "update company", "company", company.ID, map[string]interface{}{
		"slug": company.Slug,
	})
	c.JSON(http.StatusOK, company)
}

// DeleteCompany DELETE /api/companies/:id.
func (h *CompanyHandler) DeleteCompany(c *gin.Context) {
	companyID := strings.TrimSpace(c.Param("id"))
	if _, ok := h.requireCompanyAccess(c, companyID, "company:delete"); !ok {
		return
	}
	if _, err := h.db.GetCompany(companyID); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "company not found"})
		return
	}
	if err := h.db.DeleteCompany(companyID); err != nil {
		c.JSON(companyErrorStatus(err), gin.H{"error": err.Error()})
		return
	}
	h.audit.RecordOK(c, "company", "delete_company", "delete company", "company", companyID, nil)
	c.JSON(http.StatusOK, gin.H{"success": true, "detached_projects": true})
}

// ListCompanyProjects GET /api/companies/:id/projects.
func (h *CompanyHandler) ListCompanyProjects(c *gin.Context) {
	companyID := strings.TrimSpace(c.Param("id"))
	session, ok := h.requireCompanyAccess(c, companyID, "company:read")
	if !ok {
		return
	}
	if _, err := h.db.GetCompany(companyID); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "company not found"})
		return
	}
	status := strings.TrimSpace(c.Query("status"))
	search := strings.TrimSpace(c.Query("search"))
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "50"))
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}
	offset, _ := strconv.Atoi(c.Query("offset"))
	if offset < 0 {
		offset = 0
	}
	access, hasProjectRead := companyScopedAccess(session, "project:read")
	if !hasProjectRead {
		c.JSON(http.StatusOK, gin.H{"projects": []*database.Project{}, "total": 0, "limit": limit, "offset": offset})
		return
	}
	projects, err := h.db.ListCompanyProjectsForAccess(companyID, status, search, limit, offset, access)
	if err != nil {
		h.logger.Error("list company projects failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	total, err := h.db.CountCompanyProjectsForAccess(companyID, status, search, access)
	if err != nil {
		h.logger.Error("count company projects failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"projects": projects, "total": total, "limit": limit, "offset": offset})
}

// AttachProject POST /api/companies/:id/projects.
func (h *CompanyHandler) AttachProject(c *gin.Context) {
	companyID := strings.TrimSpace(c.Param("id"))
	session, ok := h.requireCompanyAccess(c, companyID, "company:write")
	if !ok {
		return
	}
	if _, err := h.db.GetCompany(companyID); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "company not found"})
		return
	}
	var req attachCompanyProjectRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	projectID := strings.TrimSpace(req.ProjectID)
	if _, err := h.db.GetProject(projectID); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "project not found"})
		return
	}
	// Attaching a project to a company is a project-scoped mutation: the caller
	// must independently hold project:write access to the project.
	if !session.Permissions["project:write"] || !h.db.UserCanAccessResource(session.UserID, session.ScopeFor("project:write"), "project", projectID) {
		h.audit.RecordFail(c, "company", "attach_project", "project attachment denied", map[string]interface{}{"company_id": companyID, "project_id": projectID})
		c.JSON(http.StatusForbidden, gin.H{"error": "no permission to attach this project"})
		return
	}
	attached, err := h.db.AttachProjectToCompany(companyID, projectID)
	if err != nil {
		c.JSON(companyErrorStatus(err), gin.H{"error": err.Error()})
		return
	}
	h.audit.RecordOK(c, "company", "attach_project", "attach project to company", "company", companyID, map[string]interface{}{
		"project_id": projectID,
		"changed":    attached,
	})
	c.JSON(http.StatusOK, gin.H{"success": true, "company_id": companyID, "project_id": projectID, "attached": attached})
}

// DetachProject DELETE /api/companies/:id/projects/:projectId.
func (h *CompanyHandler) DetachProject(c *gin.Context) {
	companyID := strings.TrimSpace(c.Param("id"))
	projectID := strings.TrimSpace(c.Param("projectId"))
	session, ok := h.requireCompanyAccess(c, companyID, "company:delete")
	if !ok {
		return
	}
	if _, err := h.db.GetCompany(companyID); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "company not found"})
		return
	}
	if !session.Permissions["project:write"] || !h.db.UserCanAccessResource(session.UserID, session.ScopeFor("project:write"), "project", projectID) {
		h.audit.RecordFail(c, "company", "detach_project", "project detach denied", map[string]interface{}{"company_id": companyID, "project_id": projectID})
		c.JSON(http.StatusForbidden, gin.H{"error": "no permission to detach this project"})
		return
	}
	detached, err := h.db.DetachProjectFromCompany(companyID, projectID)
	if err != nil {
		c.JSON(companyErrorStatus(err), gin.H{"error": err.Error()})
		return
	}
	h.audit.RecordOK(c, "company", "detach_project", "detach project from company", "company", companyID, map[string]interface{}{
		"project_id": projectID,
		"changed":    detached,
	})
	c.JSON(http.StatusOK, gin.H{"success": true, "company_id": companyID, "project_id": projectID, "detached": detached})
}

// ListCompanyAssets GET /api/companies/:id/assets.
func (h *CompanyHandler) ListCompanyAssets(c *gin.Context) {
	companyID := strings.TrimSpace(c.Param("id"))
	session, ok := h.requireCompanyAccess(c, companyID, "company:read")
	if !ok {
		return
	}
	if _, err := h.db.GetCompany(companyID); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "company not found"})
		return
	}
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	pageSize, _ := strconv.Atoi(c.DefaultQuery("page_size", "20"))
	if page < 1 {
		page = 1
	}
	if pageSize < 1 || pageSize > 100 {
		pageSize = 20
	}
	access, hasAssetRead := companyScopedAccess(session, "asset:read")
	if !hasAssetRead {
		c.JSON(http.StatusOK, gin.H{"assets": []*database.Asset{}, "total": 0, "page": page, "page_size": pageSize, "total_pages": 1})
		return
	}
	filter, err := assetListFilterFromQuery(c)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	filter.CompanyID = companyID
	assets, total, err := h.db.ListAssets(pageSize, (page-1)*pageSize, filter, access)
	if err != nil {
		h.logger.Error("list company assets failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	totalPages := (total + pageSize - 1) / pageSize
	if totalPages < 1 {
		totalPages = 1
	}
	c.JSON(http.StatusOK, gin.H{"assets": assets, "total": total, "page": page, "page_size": pageSize, "total_pages": totalPages})
}

// ListCompanyVulnerabilities GET /api/companies/:id/vulnerabilities.
func (h *CompanyHandler) ListCompanyVulnerabilities(c *gin.Context) {
	companyID := strings.TrimSpace(c.Param("id"))
	session, ok := h.requireCompanyAccess(c, companyID, "company:read")
	if !ok {
		return
	}
	if _, err := h.db.GetCompany(companyID); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "company not found"})
		return
	}
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "20"))
	offset, _ := strconv.Atoi(c.Query("offset"))
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	if offset < 0 {
		offset = 0
	}
	access, hasVulnRead := companyScopedAccess(session, "vulnerability:read")
	if !hasVulnRead {
		c.JSON(http.StatusOK, gin.H{"vulnerabilities": []*database.Vulnerability{}, "total": 0, "limit": limit, "offset": offset})
		return
	}
	filter := parseVulnerabilityListFilter(c)
	filter.CompanyID = companyID
	vulns, err := h.db.ListVulnerabilitiesForAccess(limit, offset, filter, access)
	if err != nil {
		h.logger.Error("list company vulnerabilities failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if vulns == nil {
		vulns = []*database.Vulnerability{}
	}
	total, err := h.db.CountVulnerabilitiesForAccess(filter, access)
	if err != nil {
		h.logger.Error("count company vulnerabilities failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"vulnerabilities": vulns, "total": total, "limit": limit, "offset": offset})
}

// GetCompanyOverview GET /api/companies/:id/overview
func (h *CompanyHandler) GetCompanyOverview(c *gin.Context) {
	companyID := strings.TrimSpace(c.Param("id"))
	session, ok := h.requireCompanyAccess(c, companyID, "company:read")
	if !ok {
		return
	}
	access := database.CompanyOverviewAccess{}
	if projectAccess, allowed := companyScopedAccess(session, "project:read"); allowed {
		access.IncludeProjects = true
		access.ProjectAccess = projectAccess
	}
	if assetAccess, allowed := companyScopedAccess(session, "asset:read"); allowed {
		access.IncludeAssets = true
		access.AssetAccess = assetAccess
	}
	if vulnAccess, allowed := companyScopedAccess(session, "vulnerability:read"); allowed {
		access.IncludeVulnerabilities = true
		access.VulnerabilityAccess = vulnAccess
	}
	overview, err := h.db.GetCompanyOverviewForAccess(companyID, access, 20)
	if err != nil {
		c.JSON(companyErrorStatus(err), gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, overview)
}

// beginInventorySync applies the permission, enabled-state and company checks
// shared by the offline and connector sync surfaces before any payload is read
// or any outbound request is made.
func (h *CompanyHandler) beginInventorySync(c *gin.Context, companyID string) (session security.Session, assetAccess, projectWriteAccess database.RBACListAccess, ok bool) {
	session, ok = h.requireCompanyAccess(c, companyID, "company:write")
	if !ok {
		return security.Session{}, database.RBACListAccess{}, database.RBACListAccess{}, false
	}
	if !h.inventorySyncEnabled {
		h.audit.RecordFail(c, "company", "inventory_sync", "inventory sync disabled", map[string]interface{}{"company_id": companyID})
		c.JSON(http.StatusForbidden, gin.H{"error": "company inventory sync is not enabled"})
		return security.Session{}, database.RBACListAccess{}, database.RBACListAccess{}, false
	}
	if _, err := h.db.GetCompany(companyID); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "company not found"})
		return security.Session{}, database.RBACListAccess{}, database.RBACListAccess{}, false
	}
	var hasAssetWrite bool
	assetAccess, hasAssetWrite = companyScopedAccess(session, "asset:write")
	if !hasAssetWrite {
		c.JSON(http.StatusForbidden, gin.H{"error": "inventory sync requires asset:write permission"})
		return security.Session{}, database.RBACListAccess{}, database.RBACListAccess{}, false
	}
	var hasProjectWrite bool
	projectWriteAccess, hasProjectWrite = companyScopedAccess(session, "project:write")
	if !hasProjectWrite {
		c.JSON(http.StatusForbidden, gin.H{"error": "inventory sync requires project:write permission"})
		return security.Session{}, database.RBACListAccess{}, database.RBACListAccess{}, false
	}
	return session, assetAccess, projectWriteAccess, true
}

// SyncInventory handles POST /api/companies/:id/sync.
func (h *CompanyHandler) SyncInventory(c *gin.Context) {
	companyID := strings.TrimSpace(c.Param("id"))
	session, assetAccess, projectWriteAccess, ok := h.beginInventorySync(c, companyID)
	if !ok {
		return
	}
	opts := h.syncOptions()
	raw, err := companysync.ReadBounded(c.Request.Body, opts.MaxBytes)
	if err != nil {
		status := http.StatusBadRequest
		if strings.Contains(strings.ToLower(err.Error()), "exceeds") {
			status = http.StatusRequestEntityTooLarge
		}
		c.JSON(status, gin.H{"error": err.Error()})
		return
	}
	inventory, err := companysync.Parse(raw, opts)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	h.applyInventorySync(c, session, companyID, inventory, assetAccess, projectWriteAccess, "")
}

// SyncInventoryConnector POST /api/companies/:id/sync/connector/:connector
// fetches one operator-configured inventory endpoint and applies the same
// validation, permission, rollback and audit pipeline as the offline path. The
// connector ID and URL come exclusively from server configuration; callers
// cannot supply either.
func (h *CompanyHandler) SyncInventoryConnector(c *gin.Context) {
	companyID := strings.TrimSpace(c.Param("id"))
	session, assetAccess, projectWriteAccess, ok := h.beginInventorySync(c, companyID)
	if !ok {
		return
	}
	if !h.connectors.Enabled() {
		h.audit.RecordFail(c, "company", "inventory_sync_connector", "inventory sync connectors disabled", map[string]interface{}{"company_id": companyID})
		c.JSON(http.StatusForbidden, gin.H{"error": "company inventory sync connectors are not enabled"})
		return
	}
	connectorID := strings.TrimSpace(c.Param("connector"))
	connector, err := h.connectors.Connector(connectorID)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, inventoryconnector.ErrConnectorNotFound) {
			status = http.StatusNotFound
		} else if errors.Is(err, inventoryconnector.ErrConnectorsDisabled) {
			status = http.StatusForbidden
		}
		c.JSON(status, gin.H{"error": err.Error()})
		return
	}
	raw, err := connector.Fetch(c.Request.Context())
	if err != nil {
		h.audit.RecordFail(c, "company", "inventory_sync_connector", "connector fetch failed", map[string]interface{}{
			"company_id":   companyID,
			"connector_id": connectorID,
		})
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	opts := h.syncOptions()
	opts.DefaultSource = "connector:" + connectorID
	inventory, err := companysync.Parse(raw, opts)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	h.applyInventorySync(c, session, companyID, inventory, assetAccess, projectWriteAccess, connectorID)
}

func (h *CompanyHandler) applyInventorySync(c *gin.Context, session security.Session, companyID string, inventory *companysync.Inventory, assetAccess, projectWriteAccess database.RBACListAccess, connectorID string) {
	// Resolve the full target project set and validate every project/asset
	// permission before writing anything. A company role never widens project
	// access: attachments need project:write and asset writes need asset:write
	// independently scoped access to the target project.
	existingIDs, err := h.db.ListCompanyProjectIDs(companyID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	targetProjects := make(map[string]struct{}, len(existingIDs)+len(inventory.ProjectIDs))
	for _, id := range existingIDs {
		targetProjects[id] = struct{}{}
	}
	for _, projectID := range inventory.ProjectIDs {
		if _, err := h.db.GetProject(projectID); err != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "project not found: " + projectID})
			return
		}
		if !h.db.UserCanAccessResource(session.UserID, projectWriteAccess.Scope, "project", projectID) {
			c.JSON(http.StatusForbidden, gin.H{"error": "no permission to attach project " + projectID})
			return
		}
		attachedCompany, err := h.db.CompanyForProject(projectID)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		if attachedCompany != "" && attachedCompany != companyID {
			c.JSON(http.StatusConflict, gin.H{"error": "project is already attached to another company: " + projectID})
			return
		}
		targetProjects[projectID] = struct{}{}
	}
	for _, asset := range inventory.Assets {
		projectID := strings.TrimSpace(asset.ProjectID)
		if _, ok := targetProjects[projectID]; !ok {
			c.JSON(http.StatusBadRequest, gin.H{"error": "asset project is not attached to this company: " + projectID})
			return
		}
		if !h.db.UserCanAccessResource(session.UserID, projectWriteAccess.Scope, "project", projectID) {
			c.JSON(http.StatusForbidden, gin.H{"error": "no permission to import assets into project " + projectID})
			return
		}
		// Asset writes are governed by the asset permission's own scope, which
		// can be narrower than project:write.
		if !h.db.UserCanAccessResource(session.UserID, assetAccess.Scope, "project", projectID) {
			c.JSON(http.StatusForbidden, gin.H{"error": "no permission to write assets in project " + projectID})
			return
		}
	}

	attachedCount := 0
	newlyAttached := make([]string, 0, len(inventory.ProjectIDs))
	for _, projectID := range inventory.ProjectIDs {
		attached, err := h.db.AttachProjectToCompany(companyID, projectID)
		if err != nil {
			for _, rollbackID := range newlyAttached {
				_, _ = h.db.DetachProjectFromCompany(companyID, rollbackID)
			}
			c.JSON(companyErrorStatus(err), gin.H{"error": err.Error()})
			return
		}
		if attached {
			attachedCount++
			newlyAttached = append(newlyAttached, projectID)
		}
	}
	result := database.AssetImportResult{}
	if len(inventory.Assets) > 0 {
		result, err = h.db.UpsertAssets(inventory.Assets, session.UserID, assetAccess.Scope == database.RBACScopeAll)
		if err != nil {
			// Attachments made by this request are speculative until the asset
			// import succeeds; undo them so a failed sync writes nothing.
			for _, rollbackID := range newlyAttached {
				_, _ = h.db.DetachProjectFromCompany(companyID, rollbackID)
			}
			var validationErr *database.AssetValidationError
			if errors.As(err, &validationErr) {
				c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
				return
			}
			h.logger.Error("company inventory sync failed", zap.Error(err))
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
	}

	detail := map[string]interface{}{
		"company_id":       companyID,
		"source":           inventory.Source,
		"digest":           inventory.Digest,
		"asset_count":      len(inventory.Assets),
		"project_id_count": len(inventory.ProjectIDs),
		"attached_count":   attachedCount,
		"assets_created":   result.Created,
		"assets_updated":   result.Updated,
		"assets_skipped":   result.Skipped,
	}
	response := gin.H{
		"company_id":        companyID,
		"source":            inventory.Source,
		"digest":            inventory.Digest,
		"attached_projects": attachedCount,
		"assets":            result,
		"asset_count":       len(inventory.Assets),
	}
	if connectorID != "" {
		detail["connector_id"] = connectorID
		response["connector_id"] = connectorID
	}
	h.audit.RecordOK(c, "company", "inventory_sync", "sync company inventory", "company", companyID, detail)
	c.JSON(http.StatusOK, response)
}
