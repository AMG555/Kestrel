package capability

import (
	"reflect"
	"testing"
)

func TestSetBasics(t *testing.T) {
	t.Parallel()
	var empty Set
	if !empty.Unrestricted() || !empty.Has("anything") || empty.Names() != nil {
		t.Fatalf("an empty set must be unrestricted: unrestricted=%v has=%v names=%v", empty.Unrestricted(), empty.Has("x"), empty.Names())
	}
	s := NewSet([]string{"b", "", "a", "a"})
	if s.Unrestricted() {
		t.Fatal("a populated set is not unrestricted")
	}
	if !s.Has("a") || s.Has("z") {
		t.Fatal("Has must reflect membership")
	}
	if got := s.Names(); !reflect.DeepEqual(got, []string{"a", "b"}) {
		t.Fatalf("Names must be sorted and de-duplicated, got %v", got)
	}
	if NewSet(nil).Unrestricted() != true {
		t.Fatal("a set built from no names is unrestricted")
	}
}

func TestClampUnrestrictedParentGrantsAll(t *testing.T) {
	t.Parallel()
	granted, denied := Clamp(nil, []string{"a", "b", "a"})
	if !reflect.DeepEqual(granted, []string{"a", "b"}) {
		t.Fatalf("an unrestricted parent must grant all requested (dedup, order), got %v", granted)
	}
	if len(denied) != 0 {
		t.Fatalf("an unrestricted parent must deny nothing, got %v", denied)
	}
}

func TestClampIntersectsAndDenies(t *testing.T) {
	t.Parallel()
	parent := NewSet([]string{"recon", "scan", "report"})
	granted, denied := Clamp(parent, []string{"scan", "exploit", "recon", "exploit", ""})
	if !reflect.DeepEqual(granted, []string{"scan", "recon"}) {
		t.Fatalf("grant must be the intersection in request order, got %v", granted)
	}
	if !reflect.DeepEqual(denied, []string{"exploit"}) {
		t.Fatalf("denied must be the out-of-ceiling request in order, got %v", denied)
	}
}

func TestClampUnrestrictedRequestIsBoundedByParent(t *testing.T) {
	t.Parallel()
	parent := NewSet([]string{"c", "a", "b"})
	granted, denied := Clamp(parent, nil)
	if !reflect.DeepEqual(granted, []string{"a", "b", "c"}) {
		t.Fatalf("a child asking for everything is bounded to the parent's set, got %v", granted)
	}
	if len(denied) != 0 {
		t.Fatalf("nothing is denied when the request is a superset, got %v", denied)
	}
}

func TestClampChildNeverExceedsParent(t *testing.T) {
	t.Parallel()
	// The central invariant: whatever a child requests, the grant is a subset of
	// the parent's capabilities.
	parent := NewSet([]string{"one", "two"})
	requests := [][]string{
		nil,
		{"one"},
		{"one", "two"},
		{"one", "two", "three"},
		{"three"},
	}
	for _, req := range requests {
		granted, _ := Clamp(parent, req)
		for _, g := range granted {
			if !parent.Has(g) {
				t.Fatalf("grant %q from request %v exceeds the parent ceiling", g, req)
			}
		}
	}
}
