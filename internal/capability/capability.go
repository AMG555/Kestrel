// Package capability reasons about tool capability sets and delegation ceilings.
//
// A Kestrel role's tool list is either an explicit allow-list or empty, which
// means "every tool" (unrestricted). When one agent delegates work to another — a
// supervisor transferring to a specialist, or an orchestrator dispatching a
// sub-task — the delegate must never end up holding a capability its caller does
// not hold. This package makes that ceiling explicit and testable: Clamp narrows
// a requested capability set to what the parent actually holds, and reports the
// names it denied, so a delegation can only ever narrow privilege, never widen
// it.
package capability

import "sort"

// Set is a capability set keyed by tool name. An empty (or nil) Set is
// unrestricted: it stands for "every capability", the same meaning Kestrel gives
// an empty role tool list.
type Set map[string]struct{}

// NewSet builds a Set from names, ignoring empty entries.
func NewSet(names []string) Set {
	s := make(Set, len(names))
	for _, n := range names {
		if n == "" {
			continue
		}
		s[n] = struct{}{}
	}
	return s
}

// Unrestricted reports whether the set carries no ceiling (empty means all).
func (s Set) Unrestricted() bool { return len(s) == 0 }

// Has reports whether name is in the set. An unrestricted set has every name.
func (s Set) Has(name string) bool {
	if s.Unrestricted() {
		return true
	}
	_, ok := s[name]
	return ok
}

// Names returns the set's names, sorted. An unrestricted set returns nil.
func (s Set) Names() []string {
	if s.Unrestricted() {
		return nil
	}
	out := make([]string, 0, len(s))
	for n := range s {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// Clamp narrows requested to what parent holds, returning the granted names (in
// request order, de-duplicated) and the denied names (requested but not held by
// parent, in request order, de-duplicated).
//
// Semantics mirror role tool lists, where empty means "all":
//   - An unrestricted parent grants every requested name.
//   - An unrestricted request against a bounded parent is granted exactly the
//     parent's set, so a child can never exceed its parent.
//   - Otherwise the grant is the intersection, preserving request order.
func Clamp(parent Set, requested []string) (granted, denied []string) {
	if parent.Unrestricted() {
		seen := make(map[string]struct{}, len(requested))
		for _, n := range requested {
			if n == "" {
				continue
			}
			if _, dup := seen[n]; dup {
				continue
			}
			seen[n] = struct{}{}
			granted = append(granted, n)
		}
		return granted, nil
	}

	// A bounded parent with an unrestricted request yields exactly the parent.
	if len(requested) == 0 {
		return parent.Names(), nil
	}

	seen := make(map[string]struct{}, len(requested))
	for _, n := range requested {
		if n == "" {
			continue
		}
		if _, dup := seen[n]; dup {
			continue
		}
		seen[n] = struct{}{}
		if parent.Has(n) {
			granted = append(granted, n)
		} else {
			denied = append(denied, n)
		}
	}
	return granted, denied
}
