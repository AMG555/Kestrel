package apispec

import "testing"

func TestPlanOperationTestsDerivesRiskAreasFromDeclarations(t *testing.T) {
	op := Operation{
		Method:          "POST",
		Path:            "/users/{userId}/avatar",
		AuthRequired:    true,
		SecuritySchemes: []string{"bearerAuth"},
		Parameters: []Parameter{
			{Name: "userId", In: "path", Required: true, Type: "string"},
			{Name: "avatarUrl", In: "query", Type: "string"},
			{Name: "filename", In: "query", Type: "string"},
			{Name: "callback", In: "query", Type: "string"},
		},
		RequestContentTypes: []string{"application/json", "application/xml", "application/yaml", "multipart/form-data"},
	}
	tests := PlanOperationTests(op)
	if len(tests) == 0 {
		t.Fatal("expected planned tests")
	}
	seen := make(map[string]PlannedTest)
	for _, test := range tests {
		if _, dup := seen[test.RiskArea]; dup {
			t.Fatalf("duplicate risk area %q in plan: %+v", test.RiskArea, tests)
		}
		seen[test.RiskArea] = test
		if test.TestID != op.Key()+"|"+test.RiskArea {
			t.Fatalf("test id = %q, want canonical operation + risk area", test.TestID)
		}
		if test.Operation != op.Key() || test.Method != "POST" || test.Path != op.Path {
			t.Fatalf("test operation metadata = %+v", test)
		}
		if test.Objective == "" || test.Trigger == "" || len(test.Checks) == 0 || len(test.Evidence) == 0 {
			t.Fatalf("test missing plan fields: %+v", test)
		}
	}
	for _, riskArea := range []string{
		"authentication", "authorization", "injection",
		"server_side_request_forgery", "file_handling",
		"xml_external_entity", "deserialization", "business_logic",
	} {
		if _, ok := seen[riskArea]; !ok {
			t.Errorf("missing planned risk area %q; got %+v", riskArea, tests)
		}
	}
	if _, ok := seen["information_disclosure"]; ok {
		t.Fatal("authenticated operation should not get anonymous information_disclosure plan")
	}
	if seen["authentication"].Priority != PlanPriorityHigh {
		t.Fatalf("write authentication priority = %s, want high", seen["authentication"].Priority)
	}
	if seen["authorization"].Priority != PlanPriorityHigh {
		t.Fatalf("object-reference authorization priority = %s, want high", seen["authorization"].Priority)
	}
	if seen["business_logic"].Priority != PlanPriorityMedium {
		t.Fatalf("business logic priority = %s, want medium", seen["business_logic"].Priority)
	}
	if got := seen["server_side_request_forgery"].Trigger; got == "" || !containsAll(got, "avatarUrl", "callback") {
		t.Fatalf("ssrf trigger = %q, want url-like parameters named", got)
	}
	// Tests are deterministic and ordered high priority first.
	lastRank := -1
	for _, test := range tests {
		rank := planPriorityRank(test.Priority)
		if rank < lastRank {
			t.Fatalf("tests not sorted by priority: %+v", tests)
		}
		lastRank = rank
	}
}

func TestPlanOperationTestsAnonymousReadAndInputDetection(t *testing.T) {
	op := Operation{
		Method: "GET",
		Path:   "/search",
		Parameters: []Parameter{
			{Name: "q", In: "query"},
		},
	}
	tests := PlanOperationTests(op)
	seen := make(map[string]PlannedTest)
	for _, test := range tests {
		seen[test.RiskArea] = test
	}
	if _, ok := seen["authentication"]; ok {
		t.Fatalf("anonymous read should not get authentication plan: %+v", tests)
	}
	if seen["injection"].Priority != PlanPriorityMedium {
		t.Fatalf("read injection priority = %s, want medium", seen["injection"].Priority)
	}
	if _, ok := seen["information_disclosure"]; !ok {
		t.Fatalf("anonymous read should get information_disclosure plan: %+v", tests)
	}
	if _, ok := seen["authorization"]; ok {
		t.Fatalf("anonymous read with no object reference should not get authorization plan: %+v", tests)
	}

	anonymousWrite := PlanOperationTests(Operation{Method: "POST", Path: "/jobs"})
	gotAuth := false
	for _, test := range anonymousWrite {
		if test.RiskArea == "authentication" && test.Priority == PlanPriorityMedium {
			gotAuth = true
		}
		if test.RiskArea == "authorization" && test.Priority != PlanPriorityHigh {
			t.Fatalf("anonymous write authorization priority = %s, want high", test.Priority)
		}
	}
	if !gotAuth {
		t.Fatalf("anonymous write should get an authentication-discrepancy plan: %+v", anonymousWrite)
	}
}

func TestPlanInventoryAttachesInventoryMetadataAndBoundsNames(t *testing.T) {
	inv := &Inventory{
		ID:     "inv-9",
		Source: "specs/orders.yaml",
		Operations: []Operation{
			{Method: "GET", Path: "/orders", AuthRequired: true},
		},
	}
	tests := PlanInventory(inv)
	if len(tests) == 0 {
		t.Fatal("expected planned tests")
	}
	for _, test := range tests {
		if test.InventoryID != "inv-9" || test.Source != "specs/orders.yaml" {
			t.Fatalf("planned test missing inventory metadata: %+v", test)
		}
		if len(test.TestID) == 0 || test.TestID[:len("inv-9:")] != "inv-9:" {
			t.Fatalf("planned test id = %q, want inventory prefix", test.TestID)
		}
	}
	if got := PlanInventory(nil); len(got) != 0 {
		t.Fatalf("nil inventory plan = %+v, want none", got)
	}
	names := make([]string, 0, maxPlanTriggerNames+5)
	for i := 0; i < maxPlanTriggerNames+5; i++ {
		names = append(names, "param"+string(rune('a'+i)))
	}
	clipped := clipNames(names)
	if len(clipped) != maxPlanTriggerNames+1 || clipped[len(clipped)-1] != "..." {
		t.Fatalf("clipped names = %v, want %d names plus ellipsis", clipped, maxPlanTriggerNames)
	}
}

func TestIsReviewPriorityAndIsPlanPriority(t *testing.T) {
	for _, p := range ReviewPriorities {
		if !IsReviewPriority(p) {
			t.Fatalf("IsReviewPriority(%q) = false", p)
		}
	}
	if IsReviewPriority("critical") {
		t.Fatal("IsReviewPriority accepted unknown value")
	}
	for _, p := range []string{PlanPriorityHigh, PlanPriorityMedium, PlanPriorityLow} {
		if !IsPlanPriority(p) {
			t.Fatalf("IsPlanPriority(%q) = false", p)
		}
	}
	if IsPlanPriority("info") {
		t.Fatal("IsPlanPriority accepted unsupported value")
	}
}

func containsAll(haystack string, needles ...string) bool {
	for _, needle := range needles {
		found := false
		for i := 0; i+len(needle) <= len(haystack); i++ {
			if haystack[i:i+len(needle)] == needle {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
