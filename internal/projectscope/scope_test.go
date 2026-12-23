package projectscope

import (
	"errors"
	"reflect"
	"testing"
)

func TestParseCanonicalAndAliasShapes(t *testing.T) {
	doc, err := Parse(`{"targets":["https://app.example.com"],"domains":["api.example.com"],"exclude":["*.cdn.example.com"],"notes":"web only","in_scope":["https://extra.example.com"],"out_of_scope":["staging.example.com"]}`)
	if err != nil {
		t.Fatal(err)
	}
	wantTargets := []string{"https://app.example.com", "api.example.com", "https://extra.example.com"}
	if got := doc.TargetRules(); !reflect.DeepEqual(got, wantTargets) {
		t.Fatalf("TargetRules = %v, want %v", got, wantTargets)
	}
	wantExcludes := []string{"*.cdn.example.com", "staging.example.com"}
	if got := doc.ExcludeRules(); !reflect.DeepEqual(got, wantExcludes) {
		t.Fatalf("ExcludeRules = %v, want %v", got, wantExcludes)
	}
	if doc.Notes != "web only" {
		t.Fatalf("Notes = %q", doc.Notes)
	}

	doc, err = Parse(`{"in_scope":{"domains":["example.com"],"urls":["https://example.com/app"],"cidrs":["10.0.0.0/24"]},"out_of_scope":{"domains":["*.gov"],"cidrs":["10.0.0.0/28"]}}`)
	if err != nil {
		t.Fatal(err)
	}
	wantTargets = []string{"10.0.0.0/24", "example.com", "https://example.com/app"}
	if got := doc.TargetRules(); !reflect.DeepEqual(got, wantTargets) {
		t.Fatalf("TargetRules(object) = %v, want %v", got, wantTargets)
	}
	wantExcludes = []string{"10.0.0.0/28", "*.gov"}
	if got := doc.ExcludeRules(); !reflect.DeepEqual(got, wantExcludes) {
		t.Fatalf("ExcludeRules(object) = %v, want %v", got, wantExcludes)
	}
}

func TestParseFailsClosedOnMalformedRules(t *testing.T) {
	for _, raw := range []string{
		`{"in_scope":123}`,
		`{"in_scope":"example.com"}`,
		`{"out_of_scope":true}`,
		`{"targets":"example.com"}`,
	} {
		if _, err := Parse(raw); err == nil {
			t.Errorf("Parse(%q) accepted malformed scope rules", raw)
		}
	}
	if _, err := Parse("  "); !errors.Is(err, ErrEmpty) {
		t.Fatalf("Parse(empty) error = %v, want ErrEmpty", err)
	}
}
