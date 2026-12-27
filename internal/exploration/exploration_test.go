package exploration

import (
	"strings"
	"testing"
)

func TestNormalizeNodeVocabulariesAndBounds(t *testing.T) {
	valid := &Node{
		Kind:  " INTENT ",
		Title: "  Probe /login ",
		Anchors: []Anchor{
			{ResourceType: "fact", ResourceID: "f1"},
			{ResourceType: "fact", ResourceID: "f1"},
		},
	}
	if err := NormalizeNode(valid); err != nil {
		t.Fatalf("NormalizeNode: %v", err)
	}
	if valid.Kind != KindIntent || valid.Status != StatusPending || valid.Title != "Probe /login" || len(valid.Anchors) != 1 {
		t.Fatalf("normalized node = %+v", valid)
	}

	cases := []*Node{
		nil,
		{Kind: "unknown", Title: "x"},
		{Kind: KindFact, Title: ""},
		{Kind: KindFact, Title: strings.Repeat("x", MaxTitleRunes+1)},
		{Kind: KindFact, Title: "x", Body: strings.Repeat("x", MaxBodyRunes+1)},
		{Kind: KindFact, Title: "x", Status: StatusPending},
		{Kind: KindIntent, Title: "x", Status: "bogus"},
		{Kind: KindIntent, Title: "x", ClaimedBy: "worker"},
		{Kind: KindFact, Title: "x", Anchors: []Anchor{{ResourceType: "bogus", ResourceID: "1"}}},
		{Kind: KindFact, Title: "x", Anchors: []Anchor{{ResourceType: "fact", ResourceID: ""}}},
	}
	for i, node := range cases {
		if err := NormalizeNode(node); err == nil {
			t.Fatalf("case %d unexpectedly accepted: %+v", i, node)
		}
	}
}

func TestNormalizeEdgeRejectsSelfAndUnknown(t *testing.T) {
	for _, e := range []*Edge{
		nil,
		{FromNodeID: "", ToNodeID: "b", Kind: EdgeYields},
		{FromNodeID: "a", ToNodeID: "a", Kind: EdgeYields},
		{FromNodeID: "a", ToNodeID: "b", Kind: "invented"},
		{FromNodeID: "a", ToNodeID: "b", Kind: EdgeYields, Label: strings.Repeat("x", MaxLabelRunes+1)},
	} {
		if err := NormalizeEdge(e); err == nil {
			t.Fatalf("edge unexpectedly accepted: %+v", e)
		}
	}
	good := &Edge{FromNodeID: " a ", ToNodeID: " b ", Kind: " YIELDS ", Label: " l "}
	if err := NormalizeEdge(good); err != nil {
		t.Fatalf("good edge: %v", err)
	}
	if good.FromNodeID != "a" || good.ToNodeID != "b" || good.Kind != EdgeYields || good.Label != "l" {
		t.Fatalf("normalized edge = %+v", good)
	}
}

func TestValidateIntentOutcome(t *testing.T) {
	if _, _, err := ValidateIntentOutcome("completed", ""); err == nil {
		t.Fatal("completed intent without result accepted")
	}
	if _, _, err := ValidateIntentOutcome("pending", "leftover"); err == nil {
		t.Fatal("pending intent with result accepted")
	}
	if _, _, err := ValidateIntentOutcome("claimed", "x"); err == nil {
		t.Fatal("claimed transition accepted")
	}
	status, result, err := ValidateIntentOutcome("completed", "  done  ")
	if err != nil || status != StatusCompleted || result != "done" {
		t.Fatalf("outcome = %q %q %v", status, result, err)
	}
	if _, _, err := ValidateIntentOutcome("FAILED", strings.Repeat("x", MaxResultRunes+1)); err == nil {
		t.Fatal("oversize result accepted")
	}
	if _, err := ValidateIntentClaim("  "); err == nil {
		t.Fatal("empty worker accepted")
	}
}

func TestNormalizeNodePrerequisites(t *testing.T) {
	valid := &Node{
		Kind:             " INTENT ",
		Title:            "After recon",
		BlockedBy:        []string{" intent-a ", "intent-a", "intent-b"},
		AnyOf:            []string{"intent-c"},
		RequiredFactKeys: []string{" target-auth ", "target-auth"},
	}
	if err := NormalizeNode(valid); err != nil {
		t.Fatalf("NormalizeNode: %v", err)
	}
	if len(valid.BlockedBy) != 2 || valid.BlockedBy[0] != "intent-a" || valid.BlockedBy[1] != "intent-b" {
		t.Fatalf("blocked_by = %#v", valid.BlockedBy)
	}
	if len(valid.AnyOf) != 1 || valid.AnyOf[0] != "intent-c" {
		t.Fatalf("any_of = %#v", valid.AnyOf)
	}
	if len(valid.RequiredFactKeys) != 1 || valid.RequiredFactKeys[0] != "target-auth" {
		t.Fatalf("required_fact_keys = %#v", valid.RequiredFactKeys)
	}

	many := make([]string, 0, MaxPrerequisitesPerIntent+1)
	for i := 0; i <= MaxPrerequisitesPerIntent; i++ {
		many = append(many, "intent-"+strings.Repeat("x", i+1))
	}
	cases := []*Node{
		{Kind: KindGoal, Title: "x", BlockedBy: []string{"intent-a"}},
		{Kind: KindFact, Title: "x", AnyOf: []string{"intent-a"}},
		{Kind: KindIntent, Title: "x", RequiredFactKeys: []string{"fact key"}},
		{Kind: KindIntent, Title: "x", BlockedBy: []string{""}},
		{Kind: KindIntent, Title: "x", BlockedBy: []string{strings.Repeat("a", MaxNodeIDLen+1)}},
		{Kind: KindIntent, Title: "x", AnyOf: []string{"has space"}},
		{Kind: KindIntent, Title: "x", RequiredFactKeys: []string{strings.Repeat("f", MaxNodeIDLen+1)}},
		{Kind: KindIntent, Title: "x", BlockedBy: []string{"same"}, AnyOf: []string{" same "}},
		{Kind: KindIntent, Title: "x", BlockedBy: many},
		{Kind: KindIntent, Title: "x", BlockedBy: []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j"}, AnyOf: []string{"k", "l", "m", "n", "o", "p", "q", "r", "s", "t"}, RequiredFactKeys: []string{"fact-a"}},
	}
	for i, node := range cases {
		if err := NormalizeNode(node); err == nil {
			t.Fatalf("prerequisite case %d unexpectedly accepted: %+v", i, node)
		}
	}
}

func TestEvaluateIntentsPrerequisiteReadiness(t *testing.T) {
	intents := []IntentInput{
		{ID: "done", Status: StatusCompleted},
		{ID: "failed", Status: StatusFailed},
		{ID: "after-done", Status: StatusPending, BlockedBy: []string{"done"}},
		{ID: "after-failed", Status: StatusPending, BlockedBy: []string{"failed"}},
		{ID: "after-missing", Status: StatusPending, BlockedBy: []string{"ghost"}},
		{ID: "any-ok", Status: StatusPending, AnyOf: []string{"failed", "done"}},
		{ID: "any-blocked", Status: StatusPending, AnyOf: []string{"failed", "after-failed"}},
		{ID: "fact-ok", Status: StatusPending, RequiredFactKeys: []string{"active-fact"}},
		{ID: "fact-revoked", Status: StatusPending, RequiredFactKeys: []string{"deprecated-fact"}},
		{ID: "fact-missing", Status: StatusPending, RequiredFactKeys: []string{"missing-fact"}},
		{ID: "claimed-ok", Status: StatusClaimed, BlockedBy: []string{"done"}},
	}
	facts := map[string]string{
		"active-fact":     FactActive,
		"deprecated-fact": FactDeprecated,
	}
	eval := EvaluateIntents(intents, facts)
	assertStringSlice(t, "ready", eval.Ready, []string{"after-done", "any-ok", "fact-ok"})
	assertStringSlice(t, "blocked", eval.Blocked, []string{"after-failed", "after-missing", "any-blocked", "fact-missing", "fact-revoked"})
	if len(eval.Invalidated) != 0 {
		t.Fatalf("unexpected invalidated = %#v", eval.Invalidated)
	}
	if r := eval.Intents["after-done"]; !r.Ready || !r.PrerequisitesSatisfied || len(r.Reasons) != 0 {
		t.Fatalf("after-done readiness = %+v", r)
	}
	if r := eval.Intents["claimed-ok"]; r.Ready || r.Blocked || r.Invalidated || !r.PrerequisitesSatisfied {
		t.Fatalf("claimed-ok readiness = %+v", r)
	}
	assertStringSlice(t, "after-failed reasons", eval.Intents["after-failed"].Reasons, []string{ReasonBlockedByPrefix + "failed:failed"})
	assertStringSlice(t, "after-missing reasons", eval.Intents["after-missing"].Reasons, []string{ReasonBlockedByPrefix + "ghost:missing"})
	assertStringSlice(t, "any-blocked reasons", eval.Intents["any-blocked"].Reasons, []string{
		ReasonAnyOfPrefix + "after-failed:pending",
		ReasonAnyOfPrefix + "failed:failed",
		ReasonAnyOfUnsatisfied,
	})
	assertStringSlice(t, "fact-revoked reasons", eval.Intents["fact-revoked"].Reasons, []string{ReasonRequiredFactRevokedPrefix + "deprecated-fact"})
	assertStringSlice(t, "fact-missing reasons", eval.Intents["fact-missing"].Reasons, []string{ReasonRequiredFactMissingPrefix + "missing-fact"})
}

func TestEvaluateIntentsFactRevocationAndTransitiveInvalidation(t *testing.T) {
	intents := []IntentInput{
		{ID: "base", Status: StatusCompleted, RequiredFactKeys: []string{"auth-fact"}},
		{ID: "claimed-dependent", Status: StatusClaimed, BlockedBy: []string{"base"}},
		{ID: "completed-dependent", Status: StatusCompleted, BlockedBy: []string{"base"}},
		{ID: "leaf", Status: StatusPending, BlockedBy: []string{"completed-dependent"}},
		{ID: "alternate", Status: StatusPending, AnyOf: []string{"base"}},
		{ID: "failed-dependent", Status: StatusFailed, BlockedBy: []string{"base"}},
	}
	active := EvaluateIntents(intents, map[string]string{"auth-fact": FactActive})
	assertStringSlice(t, "active ready", active.Ready, []string{"alternate", "leaf"})
	if len(active.Invalidated) != 0 {
		t.Fatalf("active invalidated = %#v", active.Invalidated)
	}

	revoked := EvaluateIntents(intents, map[string]string{"auth-fact": FactDeprecated})
	assertStringSlice(t, "revoked ready", revoked.Ready, []string{})
	assertStringSlice(t, "revoked blocked", revoked.Blocked, []string{"alternate", "leaf"})
	assertStringSlice(t, "revoked invalidated", revoked.Invalidated, []string{"base", "claimed-dependent", "completed-dependent"})
	assertStringSlice(t, "base reasons", revoked.Intents["base"].Reasons, []string{ReasonRequiredFactRevokedPrefix + "auth-fact"})
	assertStringSlice(t, "claimed dependent reasons", revoked.Intents["claimed-dependent"].Reasons, []string{ReasonBlockedByPrefix + "base:invalidated"})
	assertStringSlice(t, "completed dependent reasons", revoked.Intents["completed-dependent"].Reasons, []string{ReasonBlockedByPrefix + "base:invalidated"})
	assertStringSlice(t, "leaf reasons", revoked.Intents["leaf"].Reasons, []string{ReasonBlockedByPrefix + "completed-dependent:invalidated"})
	assertStringSlice(t, "alternate reasons", revoked.Intents["alternate"].Reasons, []string{
		ReasonAnyOfPrefix + "base:invalidated",
		ReasonAnyOfUnsatisfied,
	})
	if failed := revoked.Intents["failed-dependent"]; failed.Invalidated || failed.PrerequisitesSatisfied {
		t.Fatalf("failed-dependent readiness = %+v", failed)
	}

	// Restoring the fact reverses every derived block and invalidation without
	// mutating the stored lifecycle statuses.
	restored := EvaluateIntents(intents, map[string]string{"auth-fact": FactActive})
	assertStringSlice(t, "restored invalidated", restored.Invalidated, []string{})
	assertStringSlice(t, "restored ready", restored.Ready, []string{"alternate", "leaf"})

	// A deleted fact key is reported as missing rather than revoked.
	deleted := EvaluateIntents(intents, map[string]string{})
	assertStringSlice(t, "deleted base reasons", deleted.Intents["base"].Reasons, []string{ReasonRequiredFactMissingPrefix + "auth-fact"})
	assertStringSlice(t, "deleted invalidated", deleted.Invalidated, []string{"base", "claimed-dependent", "completed-dependent"})
}

func assertStringSlice(t *testing.T, label string, got, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s = %#v, want %#v", label, got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("%s = %#v, want %#v", label, got, want)
		}
	}
}
