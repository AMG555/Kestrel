package apispec

import (
	"strings"
	"testing"
)

func TestReviewInventoryFindsDeclarationAttentionPoints(t *testing.T) {
	inv := &Inventory{
		ID:             "inv-1",
		Source:         "specs/openapi.yaml",
		BaseURLs:       []string{"http://api.example.test/v1", "https://api.example.test/v1"},
		Unresolved:     []string{"relative-base"},
		Truncated:      true,
		UnresolvedRefs: 2,
		Operations: []Operation{
			{
				Method:       "POST",
				Path:         "/things/{id}/{missing}",
				Deprecated:   true,
				AuthRequired: false,
				Parameters: []Parameter{
					{Name: "missing", In: "path", Required: false},
					{Name: "orphan", In: "path", Required: true},
					{Name: "apiKey", In: "query"},
					{Name: "page", In: "query"},
				},
				RequestContentTypes: []string{"application/xml", "*/*"},
			},
			{
				Method: "POST",
				Path:   "/empty",
			},
			{
				Method:          "GET",
				Path:            "/me",
				AuthRequired:    true,
				SecuritySchemes: []string{"bearerAuth"},
			},
		},
	}
	obs := ReviewInventory(inv)
	if len(obs) == 0 {
		t.Fatal("expected review observations")
	}
	type key struct {
		rule     string
		priority string
	}
	counts := make(map[key]int)
	for _, o := range obs {
		if o.InventoryID != inv.ID || o.Source != inv.Source {
			t.Fatalf("observation missing inventory identity: %+v", o)
		}
		if o.Rule == "" || o.Priority == "" || o.Scope == "" || o.Message == "" {
			t.Fatalf("observation missing fields: %+v", o)
		}
		counts[key{o.Rule, o.Priority}]++
	}
	want := map[key]int{
		{ReviewRuleInsecureBaseURL, ReviewPriorityMedium}:         1,
		{ReviewRuleUnresolvedBaseURL, ReviewPriorityLow}:          1,
		{ReviewRuleTruncatedInventory, ReviewPriorityInfo}:        1,
		{ReviewRuleUnresolvedReferences, ReviewPriorityInfo}:      1,
		{ReviewRuleAuthNotRequired, ReviewPriorityHigh}:           2, // POST /things and POST /empty
		{ReviewRuleDeprecatedOperation, ReviewPriorityInfo}:       1,
		{ReviewRulePathParameterUndeclared, ReviewPriorityMedium}: 1, // id
		{ReviewRulePathParameterOptional, ReviewPriorityLow}:      1, // missing
		{ReviewRulePathParameterUnused, ReviewPriorityLow}:        1, // orphan
		{ReviewRuleCredentialQueryParam, ReviewPriorityMedium}:    1, // apiKey, not page
		{ReviewRuleXMLRequestContent, ReviewPriorityLow}:          1,
		{ReviewRuleUnrestrictedContentType, ReviewPriorityLow}:    1,
		{ReviewRuleMissingRequestBody, ReviewPriorityLow}:         1, // POST /empty
	}
	for k, wantCount := range want {
		if counts[k] != wantCount {
			t.Errorf("rule %s/%s count = %d, want %d\nobservations: %+v", k.rule, k.priority, counts[k], wantCount, obs)
		}
	}
	if counts[key{ReviewRuleCredentialQueryParam, ReviewPriorityMedium}] != 1 {
		t.Fatal("page query parameter was misclassified as credential-like")
	}
	// GET /me declares authentication and no anonymous warning.
	for _, o := range obs {
		if o.Method == "GET" && o.Path == "/me" && o.Rule == ReviewRuleAuthNotRequired {
			t.Fatalf("authenticated operation reported auth_not_required: %+v", o)
		}
	}
	// Observations are ordered by priority rank (high first, info last).
	lastRank := -1
	for _, o := range obs {
		rank := ReviewPriorityRank(o.Priority)
		if rank < lastRank {
			t.Fatalf("observations not sorted by priority: %+v", obs)
		}
		lastRank = rank
	}
}

func TestReviewInventoryRedactsBaseURLCredentials(t *testing.T) {
	obs := ReviewInventory(&Inventory{
		ID:       "inv-cred",
		BaseURLs: []string{"http://user:supersecret@api.example.test/v1"},
	})
	if len(obs) != 1 {
		t.Fatalf("observations = %+v, want insecure_base_url", obs)
	}
	if strings.Contains(obs[0].Message, "supersecret") || strings.Contains(obs[0].Message, "user") {
		t.Fatalf("review observation leaked base URL credentials: %q", obs[0].Message)
	}
	if !strings.Contains(obs[0].Message, "http://api.example.test/v1") {
		t.Fatalf("review observation lost base URL target: %q", obs[0].Message)
	}
}

func TestReviewInventoryMissingBaseURLAndNil(t *testing.T) {
	if got := ReviewInventory(nil); len(got) != 0 {
		t.Fatalf("nil inventory observations = %+v, want none", got)
	}
	obs := ReviewInventory(&Inventory{ID: "inv-empty"})
	found := false
	for _, o := range obs {
		if o.Rule == ReviewRuleMissingBaseURL && o.Priority == ReviewPriorityLow {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing base URL observation not reported: %+v", obs)
	}
}

func TestReviewOperationIgnoresCredentialLikeNonQueryParameters(t *testing.T) {
	obs := ReviewOperation(Operation{
		Method: "GET",
		Path:   "/search",
		Parameters: []Parameter{
			{Name: "apiKey", In: "header"},
			{Name: "apiKey", In: "query"},
		},
	})
	credentialCount := 0
	for _, o := range obs {
		if o.Rule == ReviewRuleCredentialQueryParam {
			credentialCount++
			if o.Location != "query" || o.Parameter != "apiKey" {
				t.Fatalf("credential observation = %+v", o)
			}
		}
	}
	if credentialCount != 1 {
		t.Fatalf("credential query observations = %d, want 1: %+v", credentialCount, obs)
	}
}
