package apispec

import (
	"fmt"
	"net/url"
	"sort"
	"strings"
)

// Review priorities are attention levels for specification review
// observations, not vulnerability severities. A declaration-level observation
// says the specification deserves a second look; it is not a finding about the
// running target.
const (
	ReviewPriorityHigh   = "high"
	ReviewPriorityMedium = "medium"
	ReviewPriorityLow    = "low"
	ReviewPriorityInfo   = "info"
)

// ReviewPriorities is the closed vocabulary of review priorities.
var ReviewPriorities = []string{ReviewPriorityHigh, ReviewPriorityMedium, ReviewPriorityLow, ReviewPriorityInfo}

// Review rule names.
const (
	ReviewRuleInsecureBaseURL         = "insecure_base_url"
	ReviewRuleUnresolvedBaseURL       = "unresolved_base_url"
	ReviewRuleMissingBaseURL          = "missing_base_url"
	ReviewRuleTruncatedInventory      = "truncated_inventory"
	ReviewRuleUnresolvedReferences    = "unresolved_references"
	ReviewRuleDeprecatedOperation     = "deprecated_operation"
	ReviewRuleAuthNotRequired         = "auth_not_required"
	ReviewRuleMissingRequestBody      = "missing_request_body"
	ReviewRulePathParameterUndeclared = "path_parameter_undeclared"
	ReviewRulePathParameterOptional   = "path_parameter_optional"
	ReviewRulePathParameterUnused     = "path_parameter_unused"
	ReviewRuleCredentialQueryParam    = "credential_query_parameter"
	ReviewRuleUnrestrictedContentType = "unrestricted_content_type"
	ReviewRuleXMLRequestContent       = "xml_request_content"
)

const (
	maxReviewPathParameters = 20
	maxReviewPathRunes      = 200
)

// ReviewObservation is one deterministic, declaration-level observation about
// an ingested API specification. It describes what the document says; the
// target may behave differently and no observation is a vulnerability finding.
type ReviewObservation struct {
	InventoryID string `json:"inventory_id,omitempty"`
	Source      string `json:"source,omitempty"`
	Rule        string `json:"rule"`
	Priority    string `json:"priority"`
	Scope       string `json:"scope"` // "inventory" or "operation"
	Operation   string `json:"operation,omitempty"`
	Method      string `json:"method,omitempty"`
	Path        string `json:"path,omitempty"`
	Location    string `json:"location,omitempty"`
	Parameter   string `json:"parameter,omitempty"`
	Message     string `json:"message"`
}

// ReviewPriorityRank orders priorities from most to least attention. An
// unknown priority sorts last.
func ReviewPriorityRank(priority string) int {
	switch priority {
	case ReviewPriorityHigh:
		return 0
	case ReviewPriorityMedium:
		return 1
	case ReviewPriorityLow:
		return 2
	case ReviewPriorityInfo:
		return 3
	default:
		return 4
	}
}

// IsReviewPriority reports whether value is a known review priority.
func IsReviewPriority(value string) bool {
	for _, priority := range ReviewPriorities {
		if value == priority {
			return true
		}
	}
	return false
}

// ReviewInventory returns deterministic declaration-level observations for an
// inventory and its operations. Nil inventories produce no observations.
func ReviewInventory(inv *Inventory) []ReviewObservation {
	if inv == nil {
		return nil
	}
	base := ReviewObservation{
		InventoryID: inv.ID,
		Source:      inv.Source,
		Scope:       "inventory",
	}
	appendObservation := func(out []ReviewObservation, obs ReviewObservation) []ReviewObservation {
		obs.InventoryID = base.InventoryID
		obs.Source = base.Source
		if obs.Scope == "" {
			obs.Scope = base.Scope
		}
		return append(out, obs)
	}

	out := make([]ReviewObservation, 0)
	for _, rawURL := range inv.BaseURLs {
		parsed, err := url.Parse(strings.TrimSpace(rawURL))
		if err == nil && strings.EqualFold(parsed.Scheme, "http") {
			out = appendObservation(out, ReviewObservation{
				Rule:     ReviewRuleInsecureBaseURL,
				Priority: ReviewPriorityMedium,
				Message:  fmt.Sprintf("Specification declares a plaintext HTTP base URL: %s.", displayBaseURL(parsed, rawURL)),
			})
		}
	}
	if len(inv.Unresolved) > 0 {
		out = appendObservation(out, ReviewObservation{
			Rule:     ReviewRuleUnresolvedBaseURL,
			Priority: ReviewPriorityLow,
			Message:  fmt.Sprintf("Specification declares %d base URL(s) that could not be resolved to an absolute address.", len(inv.Unresolved)),
		})
	}
	if len(inv.BaseURLs) == 0 && len(inv.Unresolved) == 0 {
		out = appendObservation(out, ReviewObservation{
			Rule:     ReviewRuleMissingBaseURL,
			Priority: ReviewPriorityLow,
			Message:  "Specification declares no base URL.",
		})
	}
	if inv.Truncated {
		out = appendObservation(out, ReviewObservation{
			Rule:     ReviewRuleTruncatedInventory,
			Priority: ReviewPriorityInfo,
			Message:  "Inventory parsing hit a configured bound; declared operations or metadata are partial.",
		})
	}
	if inv.UnresolvedRefs > 0 {
		out = appendObservation(out, ReviewObservation{
			Rule:     ReviewRuleUnresolvedReferences,
			Priority: ReviewPriorityInfo,
			Message:  fmt.Sprintf("Specification contains %d unresolved local reference(s) that were omitted rather than guessed.", inv.UnresolvedRefs),
		})
	}
	for _, op := range inv.Operations {
		for _, obs := range ReviewOperation(op) {
			obs.InventoryID = inv.ID
			obs.Source = inv.Source
			out = append(out, obs)
		}
	}
	sortReviewObservations(out)
	return out
}

// ReviewOperation returns deterministic declaration-level observations for one
// declared operation.
func ReviewOperation(op Operation) []ReviewObservation {
	if strings.TrimSpace(op.Method) == "" || strings.TrimSpace(op.Path) == "" {
		return nil
	}
	method := strings.ToUpper(strings.TrimSpace(op.Method))
	path := strings.TrimSpace(op.Path)
	opKey := OperationKey(method, path)
	mk := func(rule, priority string) ReviewObservation {
		return ReviewObservation{
			Rule:      rule,
			Priority:  priority,
			Scope:     "operation",
			Operation: opKey,
			Method:    method,
			Path:      path,
		}
	}

	out := make([]ReviewObservation, 0, 4)
	if !op.AuthRequired {
		priority := ReviewPriorityMedium
		if isWriteMethod(method) {
			priority = ReviewPriorityHigh
		}
		obs := mk(ReviewRuleAuthNotRequired, priority)
		obs.Message = fmt.Sprintf("Specification declares no required authentication for %s.", opKey)
		out = append(out, obs)
	}
	if op.Deprecated {
		obs := mk(ReviewRuleDeprecatedOperation, ReviewPriorityInfo)
		obs.Message = fmt.Sprintf("%s is marked deprecated in the specification.", opKey)
		out = append(out, obs)
	}

	declaredBody := hasRequestContent(op) || hasBodyParameter(op)
	if !declaredBody && methodExpectsBody(method) {
		obs := mk(ReviewRuleMissingRequestBody, ReviewPriorityLow)
		obs.Message = fmt.Sprintf("%s declares no request body or request content type.", opKey)
		out = append(out, obs)
	}

	pathTemplates := pathTemplateParameters(path)
	pathParams := make(map[string]Parameter)
	for _, param := range op.Parameters {
		if strings.EqualFold(param.In, "path") {
			pathParams[param.Name] = param
		}
	}
	declaredTemplate := make(map[string]bool, len(pathTemplates))
	for i, name := range pathTemplates {
		if i >= maxReviewPathParameters {
			break
		}
		declaredTemplate[name] = true
		param, ok := pathParams[name]
		if !ok {
			obs := mk(ReviewRulePathParameterUndeclared, ReviewPriorityMedium)
			obs.Location = "path"
			obs.Parameter = name
			obs.Message = fmt.Sprintf("Path template parameter %q has no declared path parameter for %s.", name, opKey)
			out = append(out, obs)
			continue
		}
		if !param.Required {
			obs := mk(ReviewRulePathParameterOptional, ReviewPriorityLow)
			obs.Location = "path"
			obs.Parameter = name
			obs.Message = fmt.Sprintf("Path parameter %q is declared optional; OpenAPI requires path parameters to be required.", name)
			out = append(out, obs)
		}
	}
	for _, param := range op.Parameters {
		if !strings.EqualFold(param.In, "path") {
			continue
		}
		if !declaredTemplate[param.Name] {
			obs := mk(ReviewRulePathParameterUnused, ReviewPriorityLow)
			obs.Location = "path"
			obs.Parameter = param.Name
			obs.Message = fmt.Sprintf("Declared path parameter %q does not appear in the path template.", param.Name)
			out = append(out, obs)
		}
	}

	for _, param := range op.Parameters {
		if !strings.EqualFold(param.In, "query") || !looksLikeCredentialParameter(param.Name) {
			continue
		}
		obs := mk(ReviewRuleCredentialQueryParam, ReviewPriorityMedium)
		obs.Location = "query"
		obs.Parameter = param.Name
		obs.Message = fmt.Sprintf("Query parameter %q looks credential-like; credentials in URLs can leak through logs and referrers.", param.Name)
		out = append(out, obs)
	}
	for _, contentType := range op.RequestContentTypes {
		if isUnrestrictedContentType(contentType) {
			obs := mk(ReviewRuleUnrestrictedContentType, ReviewPriorityLow)
			obs.Message = fmt.Sprintf("%s accepts an unrestricted request content type: %s.", opKey, contentType)
			out = append(out, obs)
			break
		}
	}
	for _, contentType := range op.RequestContentTypes {
		if isXMLContentType(contentType) {
			obs := mk(ReviewRuleXMLRequestContent, ReviewPriorityLow)
			obs.Message = fmt.Sprintf("%s accepts XML request content (%s); place XML parser hardening and entity-expansion checks in scope.", opKey, contentType)
			out = append(out, obs)
			break
		}
	}
	sortReviewObservations(out)
	return out
}

// SortReviewObservations orders observations deterministically by priority,
// inventory, operation, rule and parameter.
func SortReviewObservations(observations []ReviewObservation) {
	sortReviewObservations(observations)
}

func sortReviewObservations(observations []ReviewObservation) {
	sort.SliceStable(observations, func(i, j int) bool {
		a, b := observations[i], observations[j]
		if ra, rb := ReviewPriorityRank(a.Priority), ReviewPriorityRank(b.Priority); ra != rb {
			return ra < rb
		}
		if a.InventoryID != b.InventoryID {
			return a.InventoryID < b.InventoryID
		}
		if a.Operation != b.Operation {
			return a.Operation < b.Operation
		}
		if a.Rule != b.Rule {
			return a.Rule < b.Rule
		}
		if a.Location != b.Location {
			return a.Location < b.Location
		}
		if a.Parameter != b.Parameter {
			return a.Parameter < b.Parameter
		}
		return a.Message < b.Message
	})
}

func displayBaseURL(parsed *url.URL, raw string) string {
	if parsed == nil {
		return raw
	}
	clean := *parsed
	if clean.User != nil {
		clean.User = nil
	}
	return clean.String()
}

func isWriteMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case "POST", "PUT", "PATCH", "DELETE":
		return true
	default:
		return false
	}
}

func methodExpectsBody(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case "POST", "PUT", "PATCH":
		return true
	default:
		return false
	}
}

func hasRequestContent(op Operation) bool {
	return len(op.RequestContentTypes) > 0
}

func hasBodyParameter(op Operation) bool {
	for _, param := range op.Parameters {
		location := strings.ToLower(strings.TrimSpace(param.In))
		if location == "body" || location == "formdata" {
			return true
		}
	}
	return false
}

func pathTemplateParameters(path string) []string {
	out := make([]string, 0)
	seen := make(map[string]bool)
	for i := 0; i < len(path); i++ {
		if path[i] != '{' {
			continue
		}
		end := strings.IndexByte(path[i+1:], '}')
		if end < 0 {
			break
		}
		name := strings.TrimSpace(path[i+1 : i+1+end])
		i += end + 1
		if name == "" || seen[name] {
			continue
		}
		if len([]rune(name)) > maxReviewPathRunes {
			name = clipRunes(name, maxReviewPathRunes)
		}
		seen[name] = true
		out = append(out, name)
	}
	return out
}

func looksLikeCredentialParameter(name string) bool {
	normalized := normalizedParameterName(name)
	if normalized == "" {
		return false
	}
	tokens := strings.Split(normalized, "_")
	tokenSet := make(map[string]bool, len(tokens))
	for _, token := range tokens {
		if token != "" {
			tokenSet[token] = true
		}
	}
	for _, strong := range []string{"token", "secret", "password", "passwd", "passphrase", "apikey", "authorization", "jwt"} {
		if tokenSet[strong] {
			return true
		}
	}
	if tokenSet["api"] && tokenSet["key"] {
		return true
	}
	if tokenSet["access"] && tokenSet["key"] {
		return true
	}
	if tokenSet["secret"] && tokenSet["key"] {
		return true
	}
	if tokenSet["session"] && (tokenSet["id"] || tokenSet["token"]) {
		return true
	}
	switch normalized {
	case "sessionid", "session_id", "client_secret", "clientsecret", "private_key", "privatekey":
		return true
	default:
		return false
	}
}

func normalizedParameterName(name string) string {
	var b strings.Builder
	runes := []rune(strings.TrimSpace(name))
	for i, r := range runes {
		if i > 0 && r >= 'A' && r <= 'Z' {
			prev := runes[i-1]
			if (prev >= 'a' && prev <= 'z') || (prev >= '0' && prev <= '9') {
				b.WriteByte('_')
			}
		}
		switch {
		case r >= 'A' && r <= 'Z':
			b.WriteRune(r + ('a' - 'A'))
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	parts := strings.FieldsFunc(b.String(), func(r rune) bool { return r == '_' })
	return strings.Join(parts, "_")
}

func isUnrestrictedContentType(contentType string) bool {
	contentType = strings.ToLower(strings.TrimSpace(contentType))
	return contentType == "*/*" || strings.HasSuffix(contentType, "/*")
}

func isXMLContentType(contentType string) bool {
	contentType = strings.ToLower(strings.TrimSpace(contentType))
	if idx := strings.IndexByte(contentType, ';'); idx >= 0 {
		contentType = strings.TrimSpace(contentType[:idx])
	}
	return contentType == "application/xml" || contentType == "text/xml" || strings.HasSuffix(contentType, "+xml")
}
