package apispec

import (
	"fmt"
	"sort"
	"strings"
)

// Plan priorities order suggested tests from highest to lowest attention.
const (
	PlanPriorityHigh   = "high"
	PlanPriorityMedium = "medium"
	PlanPriorityLow    = "low"
)

const maxPlanTriggerNames = 10

// PlannedTest is one deterministic, declaration-derived test hypothesis for a
// declared API operation. It is a suggestion for what to check, not a
// vulnerability finding, and it sends no traffic.
type PlannedTest struct {
	TestID      string   `json:"test_id"`
	InventoryID string   `json:"inventory_id,omitempty"`
	Source      string   `json:"source,omitempty"`
	Operation   string   `json:"operation"`
	Method      string   `json:"method"`
	Path        string   `json:"path"`
	RiskArea    string   `json:"risk_area"`
	Priority    string   `json:"priority"`
	Objective   string   `json:"objective"`
	Trigger     string   `json:"trigger"`
	Checks      []string `json:"checks"`
	Evidence    []string `json:"evidence_to_capture,omitempty"`
}

// PlanInventory returns deterministic test hypotheses for every operation in
// an inventory. Nil inventories produce no tests.
func PlanInventory(inv *Inventory) []PlannedTest {
	if inv == nil {
		return nil
	}
	out := make([]PlannedTest, 0, len(inv.Operations)*3)
	for _, op := range inv.Operations {
		for _, planned := range PlanOperationTests(op) {
			planned.InventoryID = inv.ID
			planned.Source = inv.Source
			if inv.ID != "" {
				planned.TestID = inv.ID + ":" + planned.TestID
			}
			out = append(out, planned)
		}
	}
	return out
}

// PlanOperationTests returns deterministic test hypotheses for one declared
// operation, derived only from its declared method, path, parameters, content
// types and security metadata.
func PlanOperationTests(op Operation) []PlannedTest {
	method := strings.ToUpper(strings.TrimSpace(op.Method))
	path := strings.TrimSpace(op.Path)
	if method == "" || path == "" {
		return nil
	}
	opKey := OperationKey(method, path)
	out := make([]PlannedTest, 0, 6)
	add := func(riskArea, priority, objective, trigger string, checks, evidence []string) {
		out = append(out, PlannedTest{
			TestID:    opKey + "|" + riskArea,
			Operation: opKey,
			Method:    method,
			Path:      path,
			RiskArea:  riskArea,
			Priority:  priority,
			Objective: objective,
			Trigger:   trigger,
			Checks:    checks,
			Evidence:  evidence,
		})
	}

	write := isWriteMethod(method)
	hasInput := len(op.Parameters) > 0 || hasRequestContent(op) || hasBodyParameter(op)
	pathParams := parametersIn(op.Parameters, "path")
	objectParams := objectReferenceParameters(op, pathParams)
	urlParams := namedParametersMatching(op.Parameters, looksLikeURLParameter)
	fileParams := namedParametersMatching(op.Parameters, looksLikeFileParameter)
	hasXML := anyContentType(op.RequestContentTypes, isXMLContentType)
	hasSerialized := anyContentType(op.RequestContentTypes, looksLikeSerializedContentType)
	hasUpload := anyContentType(op.RequestContentTypes, looksLikeUploadContentType) ||
		anyParameterType(op.Parameters, "file") ||
		anyParameterLocation(op.Parameters, "formdata")

	// Authentication: verify declared auth is enforced, or verify an
	// anonymous state-changing declaration matches the target.
	if op.AuthRequired {
		priority := PlanPriorityMedium
		if write {
			priority = PlanPriorityHigh
		}
		trigger := "Declared authentication required"
		if len(op.SecuritySchemes) > 0 {
			trigger += " (" + strings.Join(clipNames(op.SecuritySchemes), ", ") + ")"
		}
		checks := []string{
			"Retry with no credential, then malformed or expired credentials; expect refusal and no protected data.",
			"Try another identity or lower role and confirm the declared scheme is enforced.",
		}
		if write {
			checks = append(checks, "Confirm a lower-privilege identity cannot perform the state change.")
		}
		add("authentication", priority,
			"Verify unauthenticated, invalid and insufficient credentials are refused.",
			trigger, checks,
			[]string{"request and response per credential variant", "proof no data or state change occurred"})
	} else if write {
		add("authentication", PlanPriorityMedium,
			"Verify actual authentication behavior matches the anonymous declaration.",
			"Declares no required authentication on a state-changing operation",
			[]string{
				"Send without credentials and confirm whether the change is allowed as declared.",
				"If rejected, reconcile the declared security with observed behavior.",
			},
			[]string{"anonymous request and response", "state before and after the attempt"})
	}

	// Authorization: object-level (BOLA) and function-level checks.
	if op.AuthRequired || write || len(objectParams) > 0 {
		priority := PlanPriorityMedium
		triggerReasons := make([]string, 0, 3)
		if len(objectParams) > 0 {
			priority = PlanPriorityHigh
			triggerReasons = append(triggerReasons, "resource identifier(s): "+strings.Join(clipNames(objectParams), ", "))
		}
		if write {
			priority = PlanPriorityHigh
			triggerReasons = append(triggerReasons, "state-changing method "+method)
		}
		if op.AuthRequired {
			triggerReasons = append(triggerReasons, "declared authentication")
		}
		if len(triggerReasons) == 0 {
			triggerReasons = append(triggerReasons, "declared operation")
		}
		checks := make([]string, 0, 4)
		if len(objectParams) > 0 {
			checks = append(checks,
				fmt.Sprintf("Use two identities and swap resource identifier(s) (%s); verify cross-owner access is refused.", strings.Join(clipNames(objectParams), ", ")),
				"Retry the identifier anonymously or at a lower role; expect refusal and no data.",
			)
		}
		if write {
			checks = append(checks, "Retry the write at a lower role; expect refusal and no state change.")
		}
		if hasInput {
			checks = append(checks, "Add or remove privileged body properties (role, owner); verify property-level checks.")
		}
		if len(checks) == 0 {
			checks = append(checks, "Compare responses across identities and roles for function-level gaps.")
		}
		add("authorization", priority,
			"Verify object-level and function-level authorization.",
			strings.Join(triggerReasons, "; "), checks,
			[]string{"paired identity requests and responses", "before/after state for write attempts"})
	}

	// Injection: test declared parameters and request body inputs.
	if hasInput {
		priority := PlanPriorityMedium
		if write {
			priority = PlanPriorityHigh
		}
		triggerNames := parameterNames(op.Parameters)
		triggerNames = append(triggerNames, op.RequestContentTypes...)
		trigger := "Declared input surface"
		if len(triggerNames) > 0 {
			trigger += ": " + strings.Join(clipNames(triggerNames), ", ")
		}
		add("injection", priority,
			"Check parameters and body fields for unsafe query, command or template handling.",
			trigger,
			[]string{
				"Send benign marker payloads in each declared input; compare responses, errors and timing for injection behavior.",
				"Use an out-of-band callback marker for blind cases; confirm only with an observed callback or reproducible differential.",
			},
			[]string{"baseline and marked requests", "differential, error, timing or callback evidence tied to the request"})
	}

	// SSRF: URL- or host-like parameters.
	if len(urlParams) > 0 {
		add("server_side_request_forgery", PlanPriorityHigh,
			"Verify user-controlled destinations cannot make the server fetch unintended hosts.",
			"URL/host-like parameter(s): "+strings.Join(clipNames(urlParams), ", "),
			[]string{
				"Supply a URL pointing at a controlled collaborator host for each URL-like parameter and look for a callback.",
				"Try loopback or private destinations on the approved test network and verify the server refuses them.",
			},
			[]string{"submitted destination value", "callback or refusal response tied to the request"})
	}

	// File handling: uploads, file-like parameters and multipart bodies.
	if len(fileParams) > 0 || hasUpload {
		reasons := make([]string, 0, 2)
		if len(fileParams) > 0 {
			reasons = append(reasons, "file/path-like parameter(s): "+strings.Join(clipNames(fileParams), ", "))
		}
		if hasUpload {
			reasons = append(reasons, "upload/form-data request body")
		}
		add("file_handling", PlanPriorityHigh,
			"Verify uploaded files and filename/path inputs are validated and served safely.",
			strings.Join(reasons, "; "),
			[]string{
				"Submit a harmless test file; check stored type, extension and size enforcement.",
				"Use traversal-style filename and path markers; verify rejection without reading local files.",
			},
			[]string{"uploaded file marker and response", "stored filename/content-type observation if retrievable"})
	}

	// XXE: XML request bodies.
	if hasXML {
		add("xml_external_entity", PlanPriorityHigh,
			"Verify XML parsing rejects or neutralizes entity expansion and external entities.",
			"Accepts XML request content ("+strings.Join(clipNames(op.RequestContentTypes), ", ")+")",
			[]string{
				"Submit XML with a benign internal entity and confirm whether expansion occurs in the response.",
				"Submit XML with an external entity pointing to a controlled collaborator host; tie any callback to this request.",
			},
			[]string{"submitted XML payload", "response showing or refuting expansion and any callback"})
	}

	// Unsafe deserialization content types.
	if hasSerialized {
		add("deserialization", PlanPriorityHigh,
			"Verify serialized request content is parsed with type restrictions and safe defaults.",
			"Accepts serialization-prone content ("+strings.Join(clipNames(op.RequestContentTypes), ", ")+")",
			[]string{
				"Submit a malformed or marker-bearing serialized object; inspect errors, timing and callbacks.",
				"Verify unexpected types or serialized payloads are rejected rather than deserialized.",
			},
			[]string{"submitted payload", "parser error or callback evidence tied to the request"})
	}

	// Business logic: state-changing operations.
	if write {
		add("business_logic", PlanPriorityMedium,
			"Verify server-side validation and state-transition rules.",
			"State-changing method "+method,
			[]string{
				"Replay the request; verify idempotency and state-transition constraints.",
				"Try boundary, negative or missing values; confirm server-side validation.",
				"Check that client totals, statuses or ownership fields are not trusted.",
			},
			[]string{"request sequence and resulting state", "validation error or state inconsistency evidence"})
	}

	// Information disclosure: operations with no declared authentication.
	if !op.AuthRequired {
		add("information_disclosure", PlanPriorityMedium,
			"Verify anonymous responses expose only intended public data.",
			"Declares no required authentication",
			[]string{
				"Confirm the response has no secrets, internal identifiers, stack traces or debug details.",
				"Compare with an authenticated response where available; check for excessive fields.",
			},
			[]string{"anonymous response body and headers", "comparison against a privileged response if available"})
	}

	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if ra, rb := planPriorityRank(a.Priority), planPriorityRank(b.Priority); ra != rb {
			return ra < rb
		}
		if a.Operation != b.Operation {
			return a.Operation < b.Operation
		}
		return a.RiskArea < b.RiskArea
	})
	return out
}

// SortPlannedTests orders tests deterministically by priority, operation,
// risk area and inventory.
func SortPlannedTests(tests []PlannedTest) {
	sort.SliceStable(tests, func(i, j int) bool {
		a, b := tests[i], tests[j]
		if ra, rb := planPriorityRank(a.Priority), planPriorityRank(b.Priority); ra != rb {
			return ra < rb
		}
		if a.Operation != b.Operation {
			return a.Operation < b.Operation
		}
		if a.RiskArea != b.RiskArea {
			return a.RiskArea < b.RiskArea
		}
		if a.InventoryID != b.InventoryID {
			return a.InventoryID < b.InventoryID
		}
		return a.Source < b.Source
	})
}

// IsPlanPriority reports whether value is a known test-plan priority.
func IsPlanPriority(value string) bool {
	switch value {
	case PlanPriorityHigh, PlanPriorityMedium, PlanPriorityLow:
		return true
	default:
		return false
	}
}

func planPriorityRank(priority string) int {
	switch priority {
	case PlanPriorityHigh:
		return 0
	case PlanPriorityMedium:
		return 1
	case PlanPriorityLow:
		return 2
	default:
		return 3
	}
}

func parametersIn(params []Parameter, location string) []Parameter {
	out := make([]Parameter, 0)
	for _, param := range params {
		if strings.EqualFold(strings.TrimSpace(param.In), location) {
			out = append(out, param)
		}
	}
	return out
}

func namedParametersMatching(params []Parameter, match func(string) bool) []string {
	out := make([]string, 0)
	for _, param := range params {
		if match(param.Name) {
			out = append(out, param.Name)
		}
	}
	return out
}

func objectReferenceParameters(op Operation, pathParams []Parameter) []string {
	out := make([]string, 0)
	for _, param := range pathParams {
		out = append(out, param.Name)
	}
	for _, param := range op.Parameters {
		if !strings.EqualFold(strings.TrimSpace(param.In), "query") {
			continue
		}
		if looksLikeIdentifierParameter(param.Name) {
			out = append(out, param.Name)
		}
	}
	return out
}

func looksLikeIdentifierParameter(name string) bool {
	normalized := normalizedParameterName(name)
	if normalized == "" {
		return false
	}
	tokens := strings.Split(normalized, "_")
	last := tokens[len(tokens)-1]
	if last == "id" || last == "uuid" || last == "guid" {
		return true
	}
	return normalized == "id" || normalized == "uuid" || normalized == "guid"
}

func looksLikeURLParameter(name string) bool {
	normalized := normalizedParameterName(name)
	if normalized == "" {
		return false
	}
	tokens := strings.Split(normalized, "_")
	for _, token := range tokens {
		switch token {
		case "url", "uri", "callback", "webhook", "redirect", "host", "hostname", "domain", "endpoint", "dest", "destination", "proxy", "src":
			return true
		}
	}
	return false
}

func looksLikeFileParameter(name string) bool {
	normalized := normalizedParameterName(name)
	if normalized == "" {
		return false
	}
	for _, token := range strings.Split(normalized, "_") {
		switch token {
		case "file", "filename", "filepath", "path", "document", "attachment", "upload", "download", "template", "import", "export":
			return true
		}
	}
	return false
}

func anyContentType(contentTypes []string, match func(string) bool) bool {
	for _, contentType := range contentTypes {
		if match(contentType) {
			return true
		}
	}
	return false
}

func looksLikeSerializedContentType(contentType string) bool {
	contentType = strings.ToLower(strings.TrimSpace(contentType))
	if idx := strings.IndexByte(contentType, ';'); idx >= 0 {
		contentType = strings.TrimSpace(contentType[:idx])
	}
	switch contentType {
	case "application/yaml", "application/x-yaml", "text/yaml", "text/x-yaml",
		"application/x-java-serialized-object", "application/vnd.php.serialized", "application/x-php-serialized":
		return true
	default:
		return false
	}
}

func looksLikeUploadContentType(contentType string) bool {
	contentType = strings.ToLower(strings.TrimSpace(contentType))
	if idx := strings.IndexByte(contentType, ';'); idx >= 0 {
		contentType = strings.TrimSpace(contentType[:idx])
	}
	return contentType == "multipart/form-data" || contentType == "application/octet-stream"
}

func anyParameterType(params []Parameter, want string) bool {
	for _, param := range params {
		if strings.EqualFold(strings.TrimSpace(param.Type), want) {
			return true
		}
	}
	return false
}

func anyParameterLocation(params []Parameter, want string) bool {
	for _, param := range params {
		if strings.EqualFold(strings.TrimSpace(param.In), want) {
			return true
		}
	}
	return false
}

func parameterNames(params []Parameter) []string {
	out := make([]string, 0, len(params))
	for _, param := range params {
		if param.Name != "" {
			out = append(out, param.Name)
		}
	}
	return out
}

func clipNames(names []string) []string {
	out := make([]string, 0, maxPlanTriggerNames)
	seen := make(map[string]bool)
	for _, name := range names {
		name = strings.TrimSpace(name)
		if name == "" || seen[name] {
			continue
		}
		if len(out) >= maxPlanTriggerNames {
			out = append(out, "...")
			break
		}
		seen[name] = true
		out = append(out, name)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
