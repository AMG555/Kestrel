package handler

import (
	"crypto/subtle"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"kestrel/internal/attackchain"
	"kestrel/internal/audit"
	"kestrel/internal/config"
	"kestrel/internal/database"
	"kestrel/internal/decay"
	"kestrel/internal/findings"
	"kestrel/internal/modeltier"
	"kestrel/internal/project"
	"kestrel/internal/report"
	"kestrel/internal/security"
	"kestrel/internal/testcoverage"
	"kestrel/internal/triage"
	"time"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

const maxProjectDescriptionRunes = 4000

func clampProjectDescription(s string) string {
	r := []rune(s)
	if len(r) <= maxProjectDescriptionRunes {
		return s
	}
	return string(r[:maxProjectDescriptionRunes])
}

// ProjectHandler handles project management requests.
type ProjectHandler struct {
	db            *database.DB
	logger        *zap.Logger
	authManager   *security.AuthManager
	unlockLimiter *security.RateLimiter
	reliability   modeltier.Policy
	relevance     decay.Policy
	scoring       triage.Policy
	config        *config.Config
	audit         *audit.Service
}

// NewProjectHandler creates a project management handler.
func NewProjectHandler(db *database.DB, logger *zap.Logger) *ProjectHandler {
	return &ProjectHandler{
		db:            db,
		logger:        logger,
		unlockLimiter: security.NewRateLimiter(5, 1*time.Minute),
	}
}

// SetReliabilityPolicy wires the machine-derived finding reliability annotation
// used when the public share renders a Markdown report.
func (h *ProjectHandler) SetReliabilityPolicy(p modeltier.Policy) {
	h.reliability = p
}

// SetRelevancePolicy wires the age-based finding freshness annotation used when
// the public share renders a Markdown report. It is a separate signal: a stale
// finding is flagged, never removed.
func (h *ProjectHandler) SetRelevancePolicy(p decay.Policy) {
	h.relevance = p
}

// SetScoringPolicy wires the cheap, non-LLM triage label used when the public
// share renders a Markdown report. It is a labeled hint, never a suppression.
func (h *ProjectHandler) SetScoringPolicy(p triage.Policy) {
	h.scoring = p
}

// SetAuthManager injects AuthManager for share token signing.
func (h *ProjectHandler) SetAuthManager(am *security.AuthManager) {
	h.authManager = am
}

// SetAudit wires platform audit logging.
func (h *ProjectHandler) SetAudit(s *audit.Service) {
	h.audit = s
}

type createProjectRequest struct {
	Name        string `json:"name" binding:"required"`
	Description string `json:"description"`
	ScopeJSON   string `json:"scope_json"`
	Status      string `json:"status"`
}

// updateProjectRequest is a partial update: omitted fields are not modified; passing null or empty string clears a string field.
type updateProjectRequest struct {
	Name        *string `json:"name"`
	Description *string `json:"description"`
	ScopeJSON   *string `json:"scope_json"`
	Status      *string `json:"status"`
	Pinned      *bool   `json:"pinned"`
}

// CreateProject POST /api/projects
func (h *ProjectHandler) CreateProject(c *gin.Context) {
	var req createProjectRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	p := &database.Project{
		Name:        strings.TrimSpace(req.Name),
		Description: clampProjectDescription(req.Description),
		ScopeJSON:   req.ScopeJSON,
		Status:      strings.TrimSpace(req.Status),
	}
	created, err := h.db.CreateProject(p)
	if err != nil {
		h.logger.Error("create project failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if session, ok := security.CurrentSession(c); ok {
		_ = h.db.SetResourceOwner("project", created.ID, session.UserID)
		_ = h.db.AssignResourceToUser(session.UserID, "project", created.ID)
	}
	c.JSON(http.StatusOK, created)
}

// GetDashboardSummary GET /api/projects/dashboard-summary
func (h *ProjectHandler) GetDashboardSummary(c *gin.Context) {
	limit, _ := strconv.Atoi(strings.TrimSpace(c.DefaultQuery("fact_limit", "5")))
	if limit <= 0 {
		limit = 5
	}
	if limit > 50 {
		limit = 50
	}
	session, _ := security.CurrentSession(c)
	summary, err := h.db.GetProjectDashboardSummaryForAccess(limit, session.UserID, session.Scope)
	if err != nil {
		h.logger.Error("failed to get project dashboard summary", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if summary.RecentFacts == nil {
		summary.RecentFacts = []database.ProjectDashboardFact{}
	}
	c.JSON(http.StatusOK, summary)
}

// ListProjects GET /api/projects
func (h *ProjectHandler) ListProjects(c *gin.Context) {
	status := c.Query("status")
	search := c.Query("search")
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "50"))
	offset, _ := strconv.Atoi(c.Query("offset"))
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}
	session, _ := security.CurrentSession(c)
	list, err := h.db.ListProjectsForAccess(status, search, limit, offset, session.UserID, session.Scope)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if list == nil {
		list = []*database.Project{}
	}
	total, err := h.db.CountProjectsForAccess(status, search, session.UserID, session.Scope)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"projects": list,
		"total":    total,
		"limit":    limit,
		"offset":   offset,
	})
}

// GetProjectStats GET /api/projects/:id/stats
func (h *ProjectHandler) GetProjectStats(c *gin.Context) {
	stats, err := project.GetProjectStats(h.db, c.Param("id"))
	if err != nil {
		if strings.Contains(err.Error(), "does not exist") || strings.Contains(err.Error(), "not found") {
			c.JSON(http.StatusNotFound, gin.H{"error": "project not found"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, stats)
}

// ListProjectConversations GET /api/projects/:id/conversations
func (h *ProjectHandler) ListProjectConversations(c *gin.Context) {
	projectID := c.Param("id")
	if _, err := h.db.GetProject(projectID); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "project not found"})
		return
	}
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "100"))
	offset, _ := strconv.Atoi(c.Query("offset"))
	list, err := h.db.ListConversationsByProjectID(projectID, limit, offset)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if list == nil {
		list = []*database.Conversation{}
	}
	total, _ := h.db.CountConversationsByProjectID(projectID)
	c.JSON(http.StatusOK, gin.H{
		"conversations": list,
		"total":         total,
		"limit":         limit,
		"offset":        offset,
	})
}

// GetProject GET /api/projects/:id
func (h *ProjectHandler) GetProject(c *gin.Context) {
	p, err := h.db.GetProject(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "project not found"})
		return
	}
	c.JSON(http.StatusOK, p)
}

// UpdateProject PUT /api/projects/:id
func (h *ProjectHandler) UpdateProject(c *gin.Context) {
	id := c.Param("id")
	p, err := h.db.GetProject(id)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "project not found"})
		return
	}
	var req updateProjectRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if req.Name != nil {
		s := strings.TrimSpace(*req.Name)
		if s == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "project name cannot be empty"})
			return
		}
		p.Name = s
	}
	if req.Description != nil {
		p.Description = clampProjectDescription(*req.Description)
	}
	if req.ScopeJSON != nil {
		p.ScopeJSON = *req.ScopeJSON
	}
	if req.Status != nil {
		if s := strings.TrimSpace(*req.Status); s != "" {
			p.Status = s
		}
	}
	if req.Pinned != nil {
		p.Pinned = *req.Pinned
	}
	if err := h.db.UpdateProject(p); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, p)
}

// DeleteProject DELETE /api/projects/:id
func (h *ProjectHandler) DeleteProject(c *gin.Context) {
	if err := h.db.DeleteProject(c.Param("id")); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"success": true})
}

type factLinkRequest struct {
	From       string `json:"from"`
	Type       string `json:"type"`
	Confidence string `json:"confidence,omitempty"`
}

type upsertFactRequest struct {
	FactKey                string            `json:"fact_key" binding:"required"`
	Category               string            `json:"category"`
	Summary                string            `json:"summary" binding:"required"`
	Body                   string            `json:"body"`
	Confidence             string            `json:"confidence"`
	Pinned                 bool              `json:"pinned"`
	RelatedVulnerabilityID string            `json:"related_vulnerability_id"`
	Links                  []factLinkRequest `json:"links"`
	LinksText              *string           `json:"links_text"`
}

// updateFactRequest partially updates a fact; omitted pointer fields are not modified, passing empty string clears the field (still goes through merge logic, see Upsert).
type updateFactRequest struct {
	FactKey                *string            `json:"fact_key"`
	Category               *string            `json:"category"`
	Summary                *string            `json:"summary"`
	Body                   *string            `json:"body"`
	Confidence             *string            `json:"confidence"`
	Pinned                 *bool              `json:"pinned"`
	RelatedVulnerabilityID *string            `json:"related_vulnerability_id"`
	ClearBody              bool               `json:"clear_body"`
	Links                  *[]factLinkRequest `json:"links"`
	LinksText              *string            `json:"links_text"`
}

func factLinksFromRequest(links []factLinkRequest, linksText *string) (*project.ParsedFactLinks, error) {
	if len(links) > 0 {
		parsed := &project.ParsedFactLinks{}
		for i, l := range links {
			from := strings.TrimSpace(l.From)
			edgeType := strings.TrimSpace(l.Type)
			if from == "" {
				return nil, fmt.Errorf("links[%d] must contain from", i)
			}
			if edgeType == "" {
				return nil, fmt.Errorf("links[%d] must contain type", i)
			}
			parsed.Incoming = append(parsed.Incoming, database.ProjectFactEdgeFromInput{
				From: from, Type: edgeType, Confidence: strings.TrimSpace(l.Confidence),
			})
		}
		return parsed, nil
	}
	if linksText != nil {
		in, err := project.ParseFactLinksText(*linksText)
		if err != nil {
			return nil, err
		}
		return &project.ParsedFactLinks{Incoming: in}, nil
	}
	return &project.ParsedFactLinks{Incoming: []database.ProjectFactEdgeFromInput{}}, nil
}

type factWithLinksResponse struct {
	*database.ProjectFact
	OutgoingLinks []*database.ProjectFactEdge `json:"outgoing_links,omitempty"`
	IncomingLinks []*database.ProjectFactEdge `json:"incoming_links,omitempty"`
	LinkCounts    *project.LinkCounts         `json:"link_counts,omitempty"`
}

func (h *ProjectHandler) applyFactLinksAfterUpsert(projectID string, fact *database.ProjectFact, links []factLinkRequest, linksText *string, explicitLinks, parseBody bool) error {
	if explicitLinks {
		parsed, err := factLinksFromRequest(links, linksText)
		if err != nil {
			return err
		}
		return project.PersistFactLinksFromParsed(h.db, projectID, fact.FactKey, fact.SourceConversationID, parsed, true)
	}
	if parseBody {
		inputs := project.ParseLinksFromBody(fact.Body)
		if inputs == nil {
			return nil
		}
		return project.PersistFactIncomingLinks(h.db, projectID, fact.FactKey, inputs, true)
	}
	return nil
}

func (h *ProjectHandler) factResponseWithLinks(projectID string, f *database.ProjectFact, includeLinks bool) interface{} {
	if !includeLinks || f == nil {
		return f
	}
	out, _ := h.db.ListOutgoingProjectFactEdges(projectID, f.FactKey)
	in, _ := h.db.ListIncomingProjectFactEdges(projectID, f.FactKey)
	return &factWithLinksResponse{
		ProjectFact:   f,
		OutgoingLinks: out,
		IncomingLinks: in,
	}
}

// ListFacts GET /api/projects/:id/facts (fact_key query param can retrieve a single item's details).
func (h *ProjectHandler) ListFacts(c *gin.Context) {
	projectID := c.Param("id")
	if key := strings.TrimSpace(c.Query("fact_key")); key != "" {
		f, err := h.db.GetProjectFactByKey(projectID, key)
		if err != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
			return
		}
		includeLinks := c.Query("include_links") == "1" || c.Query("include_links") == "true"
		c.JSON(http.StatusOK, h.factResponseWithLinks(projectID, f, includeLinks))
		return
	}
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "100"))
	offset, _ := strconv.Atoi(c.Query("offset"))
	filter := database.ProjectFactListFilter{
		Category:               c.Query("category"),
		Confidence:             c.Query("confidence"),
		Search:                 c.Query("search"),
		RelatedVulnerabilityID: c.Query("related_vulnerability_id"),
	}
	if c.Query("exclude_deprecated") == "1" || c.Query("exclude_deprecated") == "true" {
		filter.ExcludeDeprecated = true
	}
	list, err := h.db.ListProjectFacts(projectID, filter, limit, offset)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if list == nil {
		list = []*database.ProjectFact{}
	}
	if sparseOnly := c.Query("sparse_only"); sparseOnly == "1" || sparseOnly == "true" {
		filtered := make([]*database.ProjectFact, 0, len(list))
		for _, f := range list {
			if project.IsSparseFactBody(f.Category, f.FactKey, f.Body) {
				filtered = append(filtered, f)
			}
		}
		list = filtered
	}
	includeLinkCounts := c.Query("include_link_counts") == "1" || c.Query("include_link_counts") == "true"
	if !includeLinkCounts {
		c.JSON(http.StatusOK, list)
		return
	}
	counts, err := project.LoadProjectFactLinkCounts(h.db, projectID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	out := make([]factWithLinksResponse, 0, len(list))
	for _, f := range list {
		item := factWithLinksResponse{ProjectFact: f}
		if c, ok := counts[f.FactKey]; ok {
			cc := c
			item.LinkCounts = &cc
		}
		out = append(out, item)
	}
	c.JSON(http.StatusOK, out)
}

// ListTestObjects GET /api/projects/:id/test-objects
func (h *ProjectHandler) ListTestObjects(c *gin.Context) {
	projectID := c.Param("id")
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "200"))
	offset, _ := strconv.Atoi(c.Query("offset"))
	filter := database.TestObjectFilter{ProjectID: projectID}
	if s := strings.TrimSpace(c.Query("status")); s != "" {
		filter.Status = database.NormalizeTestObjectStatus(s)
	}
	list, err := h.db.ListTestObjects(filter, limit, offset)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if list == nil {
		list = []*database.TestObject{}
	}
	total, _ := h.db.CountTestObjects(filter)
	c.JSON(http.StatusOK, gin.H{"test_objects": list, "total": total})
}

// UpdateTestObjectStatus PATCH /api/projects/:id/test-objects/:objectId
func (h *ProjectHandler) UpdateTestObjectStatus(c *gin.Context) {
	projectID := strings.TrimSpace(c.Param("id"))
	objectID := strings.TrimSpace(c.Param("objectId"))
	object, err := h.db.GetTestObject(objectID)
	if err != nil || object == nil || strings.TrimSpace(object.ProjectID) != projectID {
		c.JSON(http.StatusNotFound, gin.H{"error": "test object not found"})
		return
	}
	var body struct {
		Status string `json:"status"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body: status is required"})
		return
	}
	updated, err := h.db.SetTestObjectStatus(objectID, database.NormalizeTestObjectStatus(body.Status), time.Now().UTC())
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, updated)
}

// GetFactGraph GET /api/projects/:id/fact-graph?view=path|full
func (h *ProjectHandler) GetFactGraph(c *gin.Context) {
	projectID := c.Param("id")
	if _, err := h.db.GetProject(projectID); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "project not found"})
		return
	}
	view := c.DefaultQuery("view", "path")
	excludeDeprecated := true
	if v := c.Query("exclude_deprecated"); v == "0" || v == "false" {
		excludeDeprecated = false
	}
	graph, err := project.BuildProjectFactGraph(h.db, projectID, view, excludeDeprecated)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if graph.Nodes == nil {
		graph.Nodes = []database.ProjectFactGraphNode{}
	}
	if graph.Edges == nil {
		graph.Edges = []database.ProjectFactGraphEdge{}
	}
	c.JSON(http.StatusOK, graph)
}

// CreateFact POST /api/projects/:id/facts
func (h *ProjectHandler) CreateFact(c *gin.Context) {
	var req upsertFactRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	projectID := c.Param("id")
	f := &database.ProjectFact{
		ProjectID:              projectID,
		FactKey:                req.FactKey,
		Category:               req.Category,
		Summary:                req.Summary,
		Body:                   req.Body,
		Confidence:             req.Confidence,
		Pinned:                 req.Pinned,
		RelatedVulnerabilityID: req.RelatedVulnerabilityID,
	}
	created, err := h.db.UpsertProjectFact(f)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	explicitLinks := req.Links != nil || req.LinksText != nil
	if err := h.applyFactLinksAfterUpsert(projectID, created, req.Links, req.LinksText, explicitLinks, !explicitLinks); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	created, _ = h.db.GetProjectFactByKey(projectID, created.FactKey)
	c.JSON(http.StatusOK, h.factResponseWithLinks(projectID, created, true))
}

// UpdateFact PUT /api/projects/:id/facts/:factId
func (h *ProjectHandler) UpdateFact(c *gin.Context) {
	projectID := c.Param("id")
	existing, err := h.db.GetProjectFact(c.Param("factId"))
	if err != nil || existing.ProjectID != projectID {
		c.JSON(http.StatusNotFound, gin.H{"error": "fact not found"})
		return
	}
	oldFactKey := existing.FactKey
	var req updateFactRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if req.FactKey != nil {
		if k := strings.TrimSpace(*req.FactKey); k != "" {
			existing.FactKey = k
		}
	}
	if req.Category != nil && strings.TrimSpace(*req.Category) != "" {
		existing.Category = *req.Category
	}
	if req.Summary != nil && strings.TrimSpace(*req.Summary) != "" {
		existing.Summary = *req.Summary
	}
	if req.ClearBody {
		existing.Body = ""
	} else if req.Body != nil {
		existing.Body = *req.Body
	}
	if req.Confidence != nil && strings.TrimSpace(*req.Confidence) != "" {
		existing.Confidence = *req.Confidence
	}
	if req.Pinned != nil {
		existing.Pinned = *req.Pinned
	}
	if req.RelatedVulnerabilityID != nil {
		existing.RelatedVulnerabilityID = *req.RelatedVulnerabilityID
	}
	updated, err := h.db.UpsertProjectFact(existing)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if oldFactKey != updated.FactKey {
		if err := h.db.RenameProjectFactKeyEdges(projectID, oldFactKey, updated.FactKey); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
	}
	if req.Links != nil || req.LinksText != nil {
		var links []factLinkRequest
		if req.Links != nil {
			links = *req.Links
		}
		if err := h.applyFactLinksAfterUpsert(projectID, updated, links, req.LinksText, true, false); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
	} else if req.ClearBody || req.Body != nil {
		if err := h.applyFactLinksAfterUpsert(projectID, updated, nil, nil, false, true); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
	}
	updated, _ = h.db.GetProjectFactByKey(projectID, updated.FactKey)
	c.JSON(http.StatusOK, h.factResponseWithLinks(projectID, updated, true))
}

// DeleteFact DELETE /api/projects/:id/facts/:factId
func (h *ProjectHandler) DeleteFact(c *gin.Context) {
	existing, err := h.db.GetProjectFact(c.Param("factId"))
	if err != nil || existing.ProjectID != c.Param("id") {
		c.JSON(http.StatusNotFound, gin.H{"error": "fact not found"})
		return
	}
	if err := h.db.DeleteProjectFact(existing.ID); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"success": true})
}

type deprecateFactRequest struct {
	FactKey string `json:"fact_key" binding:"required"`
}

// DeprecateFact POST /api/projects/:id/facts/deprecate
func (h *ProjectHandler) DeprecateFact(c *gin.Context) {
	var req deprecateFactRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err := h.db.DeprecateProjectFact(c.Param("id"), req.FactKey); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"success": true})
}

type restoreFactRequest struct {
	FactKey    string `json:"fact_key" binding:"required"`
	Confidence string `json:"confidence"` // Optional: confirmed | tentative, defaults to tentative.
}

// RestoreFact POST /api/projects/:id/facts/restore
func (h *ProjectHandler) RestoreFact(c *gin.Context) {
	var req restoreFactRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err := h.db.RestoreProjectFact(c.Param("id"), req.FactKey, req.Confidence); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"success": true})
}

type createFactEdgeRequest struct {
	SourceFactKey string `json:"source_fact_key" binding:"required"`
	TargetFactKey string `json:"target_fact_key" binding:"required"`
	EdgeType      string `json:"edge_type" binding:"required"`
	Confidence    string `json:"confidence"`
}

// ListFactEdges GET /api/projects/:id/fact-edges
func (h *ProjectHandler) ListFactEdges(c *gin.Context) {
	projectID := c.Param("id")
	edges, err := h.db.ListProjectFactEdgesByProject(projectID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if edges == nil {
		edges = []*database.ProjectFactEdge{}
	}
	c.JSON(http.StatusOK, edges)
}

// CreateFactEdge POST /api/projects/:id/fact-edges
func (h *ProjectHandler) CreateFactEdge(c *gin.Context) {
	projectID := c.Param("id")
	var req createFactEdgeRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	edge, err := h.db.AddProjectFactEdge(projectID, database.ProjectFactEdgeInput{
		To:         req.TargetFactKey,
		Type:       req.EdgeType,
		Confidence: req.Confidence,
	}, req.SourceFactKey, "")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if f, err := h.db.GetProjectFactByKey(projectID, req.TargetFactKey); err == nil {
		in, _ := h.db.ListIncomingProjectFactEdges(projectID, req.TargetFactKey)
		f.Body = project.SyncBodyLinksSection(f.Body, in)
		_, _ = h.db.UpsertProjectFact(f)
	}
	c.JSON(http.StatusOK, edge)
}

// DeleteFactEdge DELETE /api/projects/:id/fact-edges/:edgeId
func (h *ProjectHandler) DeleteFactEdge(c *gin.Context) {
	projectID := c.Param("id")
	edgeID := c.Param("edgeId")
	edge, err := h.db.GetProjectFactEdge(edgeID)
	if err != nil || edge.ProjectID != projectID {
		c.JSON(http.StatusNotFound, gin.H{"error": "edge not found"})
		return
	}
	if err := h.db.DeleteProjectFactEdge(edgeID); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if f, err := h.db.GetProjectFactByKey(projectID, edge.TargetFactKey); err == nil {
		in, _ := h.db.ListIncomingProjectFactEdges(projectID, edge.TargetFactKey)
		f.Body = project.SyncBodyLinksSection(f.Body, in)
		_, _ = h.db.UpsertProjectFact(f)
	}
	c.JSON(http.StatusOK, gin.H{"success": true})
}

// PromoteAttackChain POST /api/projects/:id/promote-attack-chain/:conversationId
func (h *ProjectHandler) PromoteAttackChain(c *gin.Context) {
	projectID := c.Param("id")
	conversationID := c.Param("conversationId")
	if conversationID == "" {
		var req struct {
			SessionID      string `json:"session_id"`
			ConversationID string `json:"conversation_id"`
		}
		if err := c.ShouldBindJSON(&req); err == nil {
			if strings.TrimSpace(req.SessionID) != "" {
				conversationID = strings.TrimSpace(req.SessionID)
			} else if strings.TrimSpace(req.ConversationID) != "" {
				conversationID = strings.TrimSpace(req.ConversationID)
			}
		}
	}
	session, ok := security.CurrentSession(c)
	if !ok || !h.db.UserCanAccessResource(session.UserID, session.Scope, "project", projectID) ||
		(conversationID != "" && !h.db.UserCanAccessResource(session.UserID, session.Scope, "conversation", conversationID)) {
		c.JSON(http.StatusForbidden, gin.H{"error": "access denied for target project or source conversation"})
		return
	}
	result, err := attackchain.PromoteToProject(h.db, projectID, conversationID)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, result)
}

type createShareRequest struct {
	TTLDays    int    `json:"ttl_days"`
	Passphrase string `json:"passphrase"`
}

// CreateSharePermalink POST /api/projects/:id/share creates a signed read-only permalink.
func (h *ProjectHandler) CreateSharePermalink(c *gin.Context) {
	projectID := strings.TrimSpace(c.Param("id"))
	if projectID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "project ID is required"})
		return
	}
	session, ok := security.CurrentSession(c)
	if !ok || !h.db.UserCanAccessResource(session.UserID, session.Scope, "project", projectID) {
		c.JSON(http.StatusForbidden, gin.H{"error": "access denied for this project"})
		return
	}
	// A share permalink's project_id is a foreign key; check the project exists so
	// an unknown id is a 404 rather than a 500 from the insert.
	if _, err := h.db.GetProject(projectID); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "project not found"})
		return
	}

	var req createShareRequest
	_ = c.ShouldBindJSON(&req)
	if req.TTLDays <= 0 {
		req.TTLDays = 30
	}
	if req.TTLDays > 365 {
		req.TTLDays = 365
	}

	expiresAt := time.Now().Add(time.Duration(req.TTLDays) * 24 * time.Hour)
	secret := h.getJWTSecret()

	token, tokenHash, err := report.CreateShareToken(projectID, expiresAt, secret)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to generate share token: " + err.Error()})
		return
	}

	passphraseHash := ""
	if strings.TrimSpace(req.Passphrase) != "" {
		hsh, err := security.HashPassword(strings.TrimSpace(req.Passphrase))
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to hash passphrase"})
			return
		}
		passphraseHash = hsh
	}

	share := &database.ReportShare{
		ProjectID:      projectID,
		TokenHash:      tokenHash,
		PassphraseHash: passphraseHash,
		ExpiresAt:      expiresAt,
		CreatedAt:      time.Now(),
	}
	if err := h.db.CreateReportShare(share); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to store share link: " + err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"id":         share.ID,
		"token":      token,
		"share_url":  "/r/" + token,
		"badge_url":  "/badge/" + projectID + "?token=" + token,
		"expires_at": expiresAt,
	})
}

// ListSharePermalinks GET /api/projects/:id/shares lists active permalinks.
func (h *ProjectHandler) ListSharePermalinks(c *gin.Context) {
	projectID := strings.TrimSpace(c.Param("id"))
	session, ok := security.CurrentSession(c)
	if !ok || !h.db.UserCanAccessResource(session.UserID, session.Scope, "project", projectID) {
		c.JSON(http.StatusForbidden, gin.H{"error": "access denied for this project"})
		return
	}
	shares, err := h.db.ListReportSharesForProject(projectID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"shares": shares})
}

// RevokeSharePermalink DELETE /api/projects/:id/shares/:shareId marks permalink as revoked.
func (h *ProjectHandler) RevokeSharePermalink(c *gin.Context) {
	projectID := strings.TrimSpace(c.Param("id"))
	shareID := strings.TrimSpace(c.Param("shareId"))
	session, ok := security.CurrentSession(c)
	if !ok || !h.db.UserCanAccessResource(session.UserID, session.Scope, "project", projectID) {
		c.JSON(http.StatusForbidden, gin.H{"error": "access denied for this project"})
		return
	}
	if err := h.db.RevokeReportShare(shareID, projectID); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "revoked"})
}

// RenderPublicShare GET /r/:token renders public read-only HTML assessment report.
func (h *ProjectHandler) RenderPublicShare(c *gin.Context) {
	token := strings.TrimSpace(c.Param("token"))
	if token == "" {
		c.String(http.StatusBadRequest, "missing share token")
		return
	}

	secret := h.getJWTSecret()
	projectID, _, err := report.VerifyShareToken(token, secret)
	if err != nil {
		c.String(http.StatusUnauthorized, "invalid or expired report link")
		return
	}

	tokenHash := database.HashShareToken(token)
	share, err := h.db.GetReportShareByTokenHash(tokenHash)
	if err != nil || share == nil || share.Revoked || time.Now().After(share.ExpiresAt) {
		c.String(http.StatusNotFound, "report share not found or revoked")
		return
	}

	project, err := h.db.GetProject(projectID)
	if err != nil || project == nil {
		c.String(http.StatusNotFound, "project not found")
		return
	}

	if share.PassphraseHash != "" {
		cookieVal, _ := c.Cookie("unlocked_share_" + share.ID)
		expectedCookie := report.SignUnlockCookie(share.ID, secret)
		if cookieVal == "" || subtle.ConstantTimeCompare([]byte(cookieVal), []byte(expectedCookie)) != 1 {
			htmlContent := report.RenderHTMLReport(report.HTMLReportOptions{
				Project:            project,
				ShareToken:         token,
				PassphraseRequired: true,
			})
			c.Data(http.StatusOK, "text/html; charset=utf-8", htmlContent)
			return
		}
	}

	access := database.RBACListAccess{Scope: database.RBACScopeAll}
	// Fail closed: every read that feeds the shared report must succeed. A store
	// that cannot be read must never render as an empty ("clean") report, and a
	// partial read must not be presented as the whole assessment.
	set, err := findings.Load(h.db, database.VulnerabilityListFilter{ProjectID: projectID}, access)
	if err != nil {
		c.String(http.StatusInternalServerError, "failed to load findings")
		return
	}
	if set.InvalidCount() > 0 && h.logger != nil {
		h.logger.Warn("shared report includes findings that failed validation",
			zap.Int("invalid", set.InvalidCount()),
			zap.String("issues", set.Summary()),
			zap.String("project_id", projectID))
	}
	vulns := set.Items
	execs, err := h.db.GetToolExecutionsForProject(projectID, 200)
	if err != nil {
		c.String(http.StatusInternalServerError, "failed to load tool executions")
		return
	}
	decisions, err := h.db.ListDecisions(database.DecisionLogFilter{ProjectID: projectID}, 500, 0)
	if err != nil {
		c.String(http.StatusInternalServerError, "failed to load decision log")
		return
	}
	verdicts, err := h.db.VerificationMap(projectID)
	if err != nil {
		c.String(http.StatusInternalServerError, "failed to load verification state")
		return
	}
	testObjects, err := h.db.ListTestObjects(database.TestObjectFilter{ProjectID: projectID}, 500, 0)
	if err != nil {
		c.String(http.StatusInternalServerError, "failed to load test objects")
		return
	}
	testCoverage, err := h.db.ListTestCoverageEntries(projectID, testcoverage.Filter{})
	if err != nil {
		c.String(http.StatusInternalServerError, "failed to load test coverage ledger")
		return
	}

	go func() {
		_ = h.db.IncrementReportShareViews(share.ID)
	}()

	if c.Query("format") == "markdown" || c.Query("format") == "md" {
		mdContent := report.RenderMarkdownReport(report.MarkdownReportOptions{
			Project:        project,
			Vulns:          vulns,
			ToolExecutions: execs,
			GeneratedAt:    time.Now().UTC(),
			Assessment:     report.BuildAssessment(execs),
			Coverage:       report.BuildCoverage(execs),
			Decisions:      decisions,
			TestObjects:    testObjects,
			TestCoverage:   testCoverage,
			Verdicts:       verdicts,
			Reliability:    h.reliability,
			Relevance:      h.relevance,
			Scoring:        h.scoring,
		})
		c.Data(http.StatusOK, "text/markdown; charset=utf-8", []byte(mdContent))
		return
	}

	if c.Query("format") == "json" || strings.Contains(c.GetHeader("Accept"), "application/json") {
		payload := gin.H{
			"project":         project,
			"vulnerabilities": vulns,
			"tool_executions": execs,
			"test_objects":    testObjects,
			"views":           share.Views + 1,
			"expires_at":      share.ExpiresAt,
		}
		// The opt-in agent-reported coverage ledger is omitted while empty so a
		// default share payload keeps its existing shape.
		if len(testCoverage) > 0 {
			payload["test_coverage"] = testCoverage
		}
		c.JSON(http.StatusOK, payload)
		return
	}

	htmlContent := report.RenderHTMLReport(report.HTMLReportOptions{
		Project:        project,
		Vulns:          vulns,
		ToolExecutions: execs,
		ShareToken:     token,
	})
	c.Data(http.StatusOK, "text/html; charset=utf-8", htmlContent)
}

// UnlockPublicShare POST /r/:token/unlock verifies passphrase and unlocks report with rate limiting.
func (h *ProjectHandler) UnlockPublicShare(c *gin.Context) {
	if h.unlockLimiter != nil && !h.unlockLimiter.Allow(c.ClientIP()) {
		c.String(http.StatusTooManyRequests, "too many unlock attempts; please wait a moment")
		return
	}
	token := strings.TrimSpace(c.Param("token"))
	secret := h.getJWTSecret()
	_, _, err := report.VerifyShareToken(token, secret)
	if err != nil {
		c.String(http.StatusUnauthorized, "invalid share token")
		return
	}

	tokenHash := database.HashShareToken(token)
	share, err := h.db.GetReportShareByTokenHash(tokenHash)
	if err != nil || share == nil || share.Revoked || time.Now().After(share.ExpiresAt) {
		c.String(http.StatusNotFound, "report not found or expired")
		return
	}

	passphrase := c.PostForm("passphrase")
	if !security.VerifyPasswordHash(passphrase, share.PassphraseHash) {
		c.String(http.StatusForbidden, "incorrect passphrase")
		return
	}

	cookieVal := report.SignUnlockCookie(share.ID, secret)
	isSecure := c.Request.TLS != nil || c.Request.Header.Get("X-Forwarded-Proto") == "https"
	c.SetCookie("unlocked_share_"+share.ID, cookieVal, 3600*24, "/", "", isSecure, true)
	c.Redirect(http.StatusFound, "/r/"+token)
}

// RenderProjectBadge GET /badge/:project_id generates shields.io SVG status badge.
func (h *ProjectHandler) RenderProjectBadge(c *gin.Context) {
	projectID := strings.TrimSpace(c.Param("project_id"))
	token := strings.TrimSpace(c.Query("token"))

	if token != "" {
		secret := h.getJWTSecret()
		tokProj, _, err := report.VerifyShareToken(token, secret)
		if err != nil || tokProj != projectID {
			c.String(http.StatusUnauthorized, "invalid badge token")
			return
		}
	}

	access := database.RBACListAccess{Scope: database.RBACScopeAll}
	// Fail closed: a badge that cannot read the findings store must not render
	// "0 critical" as if the project were clean.
	set, err := findings.Load(h.db, database.VulnerabilityListFilter{ProjectID: projectID}, access)
	if err != nil {
		c.Header("Cache-Control", "no-store")
		c.String(http.StatusServiceUnavailable, "finding store unavailable")
		return
	}
	vulns := set.Valid()

	// ?metric=verified renders a verification-coverage badge instead of the
	// severity badge.
	if strings.EqualFold(strings.TrimSpace(c.Query("metric")), "verified") {
		// Fail closed: an unreadable verification store would render every
		// finding as unverified, which is a claim about the data, not a fact.
		verdicts, err := h.db.VerificationMap(projectID)
		if err != nil {
			c.Header("Cache-Control", "no-store")
			c.String(http.StatusServiceUnavailable, "verification store unavailable")
			return
		}
		verified := 0
		for _, v := range vulns {
			if verdicts[v.ID] == "verified" {
				verified++
			}
		}
		svgData := report.GenerateVerificationBadgeSVG(verified, len(vulns))
		c.Header("Content-Type", "image/svg+xml; charset=utf-8")
		c.Header("Cache-Control", "no-cache, max-age=60")
		c.Data(http.StatusOK, "image/svg+xml; charset=utf-8", svgData)
		return
	}

	var critical, high, medium, low int
	for _, v := range vulns {
		switch strings.ToLower(strings.TrimSpace(v.Severity)) {
		case "critical":
			critical++
		case "high":
			high++
		case "medium":
			medium++
		case "low":
			low++
		}
	}

	// A finding whose severity is unrecognized is passed through as unrated so
	// the badge cannot report a cleaner project than the store actually holds.
	svgData := report.GenerateBadgeSVGWithUnrated(critical, high, medium, low, set.UnratedCount())
	c.Header("Content-Type", "image/svg+xml; charset=utf-8")
	c.Header("Cache-Control", "no-cache, max-age=60")
	c.Data(http.StatusOK, "image/svg+xml; charset=utf-8", svgData)
}

func (h *ProjectHandler) getJWTSecret() []byte {
	if h.authManager != nil {
		return h.authManager.JWTSecret()
	}
	return []byte("kestrel-default-share-secret-key-32b")
}
