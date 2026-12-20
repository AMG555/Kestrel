package exploration

import (
	"strings"
	"testing"
)

func TestNormalizeNodeVocabulariesAndBounds(t *testing.T) {
	valid := &Node{
		Kind: " INTENT ",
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
