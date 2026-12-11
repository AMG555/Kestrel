// Package apispec extracts the surface an API specification declares, so a run
// can be scoped and authorized against what the API says it exposes rather than
// against a hand-typed list. It reads OpenAPI 3.x `servers` and Swagger 2.0
// `host`/`basePath`/`schemes` and returns the absolute base URLs the document
// declares; a declared URL that cannot be resolved to an absolute address
// (a relative server path, or a template variable with no default) is reported
// as unresolved rather than silently dropped, so nobody mistakes a partial
// surface for the whole one.
package apispec

import (
	"fmt"
	"net/url"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

// Spec is the declared surface of an API specification.
type Spec struct {
	// Title and Version are the document's info block, when present.
	Title   string `json:"title,omitempty"`
	Version string `json:"version,omitempty"`
	// BaseURLs are the absolute base URLs the document declares, in declaration
	// order, deduplicated.
	BaseURLs []string `json:"base_urls"`
	// Unresolved are declared base URLs that could not be turned into an
	// absolute address (a relative path, or an unresolved template variable),
	// kept so the caller can refuse or report them instead of ignoring them.
	Unresolved []string `json:"unresolved,omitempty"`
}

// Load reads and parses an API specification file.
func Load(path string) (*Spec, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read API specification %s: %w", path, err)
	}
	spec, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return spec, nil
}

type document struct {
	OpenAPI string      `yaml:"openapi"`
	Swagger string      `yaml:"swagger"`
	Info    infoBlock   `yaml:"info"`
	Servers []serverObj `yaml:"servers"`
	Host    string      `yaml:"host"`
	// BasePath is Swagger 2.0 (the field name is version-specific).
	BasePath string   `yaml:"basePath"`
	Schemes  []string `yaml:"schemes"`
}

type infoBlock struct {
	Title   string `yaml:"title"`
	Version string `yaml:"version"`
}

type serverObj struct {
	URL       string                 `yaml:"url"`
	Variables map[string]variableObj `yaml:"variables"`
}

type variableObj struct {
	Default string `yaml:"default"`
}

// Parse reads an OpenAPI 3.x or Swagger 2.0 document (JSON or YAML — YAML is a
// superset of JSON) and returns its declared base URLs.
func Parse(data []byte) (*Spec, error) {
	var doc document
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse API specification: %w", err)
	}
	spec := &Spec{Title: strings.TrimSpace(doc.Info.Title), Version: strings.TrimSpace(doc.Info.Version)}

	switch {
	case strings.HasPrefix(strings.TrimSpace(doc.OpenAPI), "3"):
		for _, s := range doc.Servers {
			spec.consider(resolveServerURL(s))
		}
	case strings.TrimSpace(doc.Swagger) == "2.0":
		host := strings.TrimSpace(doc.Host)
		if host == "" {
			spec.Unresolved = append(spec.Unresolved, "(swagger host is empty)")
			break
		}
		schemes := doc.Schemes
		if len(schemes) == 0 {
			schemes = []string{"https"}
		}
		basePath := strings.TrimSpace(doc.BasePath)
		for _, scheme := range schemes {
			spec.consider(fmt.Sprintf("%s://%s%s", strings.TrimSpace(scheme), host, basePath))
		}
	default:
		return nil, fmt.Errorf("not an OpenAPI 3.x or Swagger 2.0 document (found openapi=%q swagger=%q)", strings.TrimSpace(doc.OpenAPI), strings.TrimSpace(doc.Swagger))
	}
	return spec, nil
}

// consider classifies a candidate base URL as absolute (usable) or unresolved.
func (s *Spec) consider(candidate string) {
	candidate = strings.TrimSpace(candidate)
	if candidate == "" {
		return
	}
	if isAbsoluteHTTPURL(candidate) {
		if !contains(s.BaseURLs, candidate) {
			s.BaseURLs = append(s.BaseURLs, candidate)
		}
		return
	}
	if !contains(s.Unresolved, candidate) {
		s.Unresolved = append(s.Unresolved, candidate)
	}
}

// resolveServerURL substitutes OpenAPI server variable defaults into a server
// URL, leaving any variable without a default in place (which then fails the
// absolute-URL check and is reported as unresolved).
func resolveServerURL(s serverObj) string {
	out := strings.TrimSpace(s.URL)
	if out == "" {
		return ""
	}
	for name, v := range s.Variables {
		if def := strings.TrimSpace(v.Default); def != "" {
			out = strings.ReplaceAll(out, "{"+name+"}", def)
		}
	}
	return out
}

// isAbsoluteHTTPURL reports whether raw is an absolute http/https URL with a host.
func isAbsoluteHTTPURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return false
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
		return true
	default:
		return false
	}
}

func contains(list []string, value string) bool {
	for _, v := range list {
		if v == value {
			return true
		}
	}
	return false
}
