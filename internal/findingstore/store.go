// Package findingstore is the one interface through which findings are read and
// written, with two backends that can sit behind it.
//
// Kestrel's finding loads are read many times over for a single run — the
// canonical report document, the fail-closed gate, the evidence bundle, the
// dedupe pass and the dashboard all re-read the same finding set — and each of
// those reads is a SQLite round trip against the durable system of record. The
// interface here lets a run put a hot, in-process backend in front of that
// durable one so repeated reads are answered from memory, while every write
// still lands in SQLite, which stays the single source of truth.
//
// The durable backend is *database.DB, which already implements Store, so
// nothing that holds the database has to change: it satisfies the interface as
// it is. The hot backend is the in-process memo in cache.go.
package findingstore

import "kestrel/internal/database"

// Store is the findings persistence boundary. Its method set mirrors the
// finding methods on *database.DB exactly, so the database satisfies the
// interface structurally and a caller can hold a Store without knowing which
// backend it is.
//
// A method that returns nothing to write must return an error rather than an
// empty result when the read fails — a store that could not be read must never
// be presented as a clean ("no findings") outcome.
type Store interface {
	// CreateVulnerability persists a new finding and returns it with its
	// assigned id and normalized fields.
	CreateVulnerability(v *database.Vulnerability) (*database.Vulnerability, error)
	// GetVulnerability reads one finding by id.
	GetVulnerability(id string) (*database.Vulnerability, error)
	// ListVulnerabilities lists findings without an access scope.
	ListVulnerabilities(limit, offset int, filter database.VulnerabilityListFilter) ([]*database.Vulnerability, error)
	// ListVulnerabilitiesForAccess lists findings the access scope may see.
	ListVulnerabilitiesForAccess(limit, offset int, filter database.VulnerabilityListFilter, access database.RBACListAccess) ([]*database.Vulnerability, error)
	// CountVulnerabilities counts findings without an access scope.
	CountVulnerabilities(filter database.VulnerabilityListFilter) (int, error)
	// CountVulnerabilitiesForAccess counts findings the access scope may see.
	CountVulnerabilitiesForAccess(filter database.VulnerabilityListFilter, access database.RBACListAccess) (int, error)
	// UpdateVulnerability updates a finding in place.
	UpdateVulnerability(id string, v *database.Vulnerability) error
	// DeleteVulnerability deletes one finding by id.
	DeleteVulnerability(id string) error
	// DeleteVulnerabilitiesByFilterForAccess deletes the findings a filter and
	// access scope select, returning how many rows were removed.
	DeleteVulnerabilitiesByFilterForAccess(filter database.VulnerabilityListFilter, access database.RBACListAccess) (int64, error)
	// GetVulnerabilityStatsForAccess returns severity/status tallies for the
	// findings a filter and access scope select.
	GetVulnerabilityStatsForAccess(filter database.VulnerabilityListFilter, access database.RBACListAccess) (map[string]interface{}, error)
	// GetVulnerabilityFilterOptionsForAccess returns the distinct filter values
	// the access scope may see.
	GetVulnerabilityFilterOptionsForAccess(access database.RBACListAccess) (map[string][]string, error)
}

// The durable SQLite store implements Store as-is; a compile-time assertion
// keeps that true, so a caller may always hand a *database.DB to code that
// wants a Store.
var _ Store = (*database.DB)(nil)
