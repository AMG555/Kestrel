package apispec

import "strings"

var httpMethodSet = func() map[string]bool {
	m := make(map[string]bool, len(methodOrder))
	for _, method := range methodOrder {
		m[strings.ToUpper(method)] = true
	}
	return m
}()

// OperationKey returns the canonical surface key for a declared operation:
// upper-case method, one space, then the declared path exactly as written.
// Coverage entries are matched against this key only by exact equality after
// method-case normalization, so a sibling path or a concrete instance path is
// never silently counted as coverage for a templated operation.
func OperationKey(method, path string) string {
	return strings.ToUpper(strings.TrimSpace(method)) + " " + strings.TrimSpace(path)
}

// Key returns the canonical surface key for the operation.
func (o Operation) Key() string {
	return OperationKey(o.Method, o.Path)
}

// NormalizeSurface canonicalizes a coverage-ledger surface string for exact
// matching against an OperationKey. When the surface starts with an HTTP method
// the method is upper-cased and the single separating whitespace is trimmed;
// any suffix after the path (for example a parameter hint) is preserved, so it
// does not accidentally match a declared operation key.
func NormalizeSurface(surface string) string {
	surface = strings.TrimSpace(surface)
	if surface == "" {
		return ""
	}
	idx := strings.IndexAny(surface, " \t")
	if idx <= 0 {
		return surface
	}
	method := strings.ToUpper(surface[:idx])
	if !httpMethodSet[method] {
		return surface
	}
	return method + " " + strings.TrimSpace(surface[idx+1:])
}

// IsHTTPMethod reports whether value is one of the OpenAPI path-item methods
// this package inventories.
func IsHTTPMethod(value string) bool {
	return httpMethodSet[strings.ToUpper(strings.TrimSpace(value))]
}
