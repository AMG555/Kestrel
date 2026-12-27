package findingstore

import (
	"fmt"
	"sync"
	"sync/atomic"

	"kestrel/internal/config"
	"kestrel/internal/database"
)

// defaultMaxEntries bounds the hot backend so a process that reads a great many
// distinct filter combinations cannot grow it without limit. When the bound is
// reached the hot backend is dropped wholesale rather than evicted one key at a
// time: a findings read is cheap to recompute, and a full reset can never serve
// a stale entry.
const defaultMaxEntries = 2048

// Cached puts a hot, in-process backend in front of a durable one behind the
// single Store interface.
//
// Reads are answered from memory when the same read was already served, and
// fall through to the durable backend on a miss — a read error is returned, never
// memoized and never converted to an empty result. Every write goes to the
// durable backend first and, once it succeeds, drops the hot backend entirely,
// so a value can never be newer in memory than it is in SQLite. A read whose
// answer depends on state a finding write does not touch — a scoped read that
// depends on RBAC assignments, or a task-scoped read that joins batch_tasks — is
// always served by the durable backend rather than risk a stale answer.
//
// The durable backend remains the single source of truth; the hot backend is an
// accelerator that can be dropped at any moment without loss.
type Cached struct {
	durable Store

	mu      sync.Mutex
	entries map[string]any
	max     int

	hits   atomic.Int64
	misses atomic.Int64
}

// NewCached wraps durable in the hot backend. A non-positive maxEntries uses the
// package default.
func NewCached(durable Store, maxEntries int) *Cached {
	if maxEntries <= 0 {
		maxEntries = defaultMaxEntries
	}
	return &Cached{durable: durable, entries: make(map[string]any), max: maxEntries}
}

// Open returns the findings store the configuration asks for: the durable
// backend alone (the default), or the durable backend fronted by the hot one
// when findings.cache is enabled. It never returns nil for a non-nil durable
// store.
func Open(cfg *config.Config, durable Store) Store {
	if durable == nil {
		return nil
	}
	if cfg == nil || !cfg.Findings.Cache {
		return durable
	}
	return NewCached(durable, cfg.Findings.CacheMaxEntries)
}

// CacheStats reports the hot backend's counters for a log line or a doctor
// check: how many reads were served from memory, how many fell through, and how
// many entries are held.
func (c *Cached) CacheStats() (hits, misses int64, entries int) {
	c.mu.Lock()
	entries = len(c.entries)
	c.mu.Unlock()
	return c.hits.Load(), c.misses.Load(), entries
}

// lookup returns the memoized value for key, or nil on a miss.
func (c *Cached) lookup(key string) (any, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.entries[key]
	if ok {
		c.hits.Add(1)
		return v, true
	}
	c.misses.Add(1)
	return nil, false
}

// store memoizes value for key, dropping the whole map first if it has reached
// the bound.
func (c *Cached) store(key string, value any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.entries) >= c.max {
		c.entries = make(map[string]any)
	}
	c.entries[key] = value
}

// invalidate drops the entire hot backend. It is called after every write that
// reaches the durable backend, so a later read can only reflect the new durable
// state.
func (c *Cached) invalidate() {
	c.mu.Lock()
	c.entries = make(map[string]any)
	c.mu.Unlock()
}

// Invalidate drops the hot backend of a store built by Open, if it has one. It
// is a no-op for a plain durable store and for nil. An embedder calls it when a
// write path that does not go through the store has changed the durable
// findings, so a later read cannot serve a value that predates the change.
func Invalidate(store Store) {
	if c, ok := store.(*Cached); ok {
		c.invalidate()
	}
}

// cacheable reports whether a read's answer can safely be memoized. A read whose
// answer depends on state a finding write does not invalidate — a scoped read
// (RBAC assignments) or a task-scoped read (the batch_tasks join) — is left to
// the durable backend.
func cacheable(filter database.VulnerabilityListFilter, access database.RBACListAccess) bool {
	if access.Scope != database.RBACScopeAll {
		return false
	}
	return filter.TaskID == ""
}

func filterKey(op string, limit, offset int, filter database.VulnerabilityListFilter, access database.RBACListAccess) string {
	return fmt.Sprintf("%s|%d|%d|%+v|%+v", op, limit, offset, filter, access)
}

// CreateVulnerability writes through to the durable backend and drops the hot
// backend on success.
func (c *Cached) CreateVulnerability(v *database.Vulnerability) (*database.Vulnerability, error) {
	created, err := c.durable.CreateVulnerability(v)
	if err != nil {
		return nil, err
	}
	c.invalidate()
	return created, nil
}

// UpdateVulnerability writes through to the durable backend and drops the hot
// backend on success.
func (c *Cached) UpdateVulnerability(id string, v *database.Vulnerability) error {
	if err := c.durable.UpdateVulnerability(id, v); err != nil {
		return err
	}
	c.invalidate()
	return nil
}

// DeleteVulnerability writes through to the durable backend and drops the hot
// backend on success.
func (c *Cached) DeleteVulnerability(id string) error {
	if err := c.durable.DeleteVulnerability(id); err != nil {
		return err
	}
	c.invalidate()
	return nil
}

// DeleteVulnerabilitiesByFilterForAccess writes through to the durable backend
// and drops the hot backend on success.
func (c *Cached) DeleteVulnerabilitiesByFilterForAccess(filter database.VulnerabilityListFilter, access database.RBACListAccess) (int64, error) {
	n, err := c.durable.DeleteVulnerabilitiesByFilterForAccess(filter, access)
	if err != nil {
		return 0, err
	}
	c.invalidate()
	return n, nil
}

// GetVulnerability serves a single finding from the hot backend, reading
// through to the durable backend on a miss.
func (c *Cached) GetVulnerability(id string) (*database.Vulnerability, error) {
	key := "get|" + id
	if v, ok := c.lookup(key); ok {
		return copyVulnerability(v.(*database.Vulnerability)), nil
	}
	v, err := c.durable.GetVulnerability(id)
	if err != nil {
		return nil, err
	}
	c.store(key, copyVulnerability(v))
	return v, nil
}

// ListVulnerabilities serves the unscoped list through the access-aware path.
func (c *Cached) ListVulnerabilities(limit, offset int, filter database.VulnerabilityListFilter) ([]*database.Vulnerability, error) {
	return c.ListVulnerabilitiesForAccess(limit, offset, filter, database.RBACListAccess{Scope: database.RBACScopeAll})
}

// ListVulnerabilitiesForAccess serves a list from the hot backend when the read
// is cacheable, reading through on a miss.
func (c *Cached) ListVulnerabilitiesForAccess(limit, offset int, filter database.VulnerabilityListFilter, access database.RBACListAccess) ([]*database.Vulnerability, error) {
	if !cacheable(filter, access) {
		return c.durable.ListVulnerabilitiesForAccess(limit, offset, filter, access)
	}
	key := filterKey("list", limit, offset, filter, access)
	if v, ok := c.lookup(key); ok {
		return copyVulnerabilities(v.([]*database.Vulnerability)), nil
	}
	items, err := c.durable.ListVulnerabilitiesForAccess(limit, offset, filter, access)
	if err != nil {
		return nil, err
	}
	c.store(key, items)
	return copyVulnerabilities(items), nil
}

// CountVulnerabilities serves the unscoped count through the access-aware path.
func (c *Cached) CountVulnerabilities(filter database.VulnerabilityListFilter) (int, error) {
	return c.CountVulnerabilitiesForAccess(filter, database.RBACListAccess{Scope: database.RBACScopeAll})
}

// CountVulnerabilitiesForAccess serves a count from the hot backend when the
// read is cacheable, reading through on a miss.
func (c *Cached) CountVulnerabilitiesForAccess(filter database.VulnerabilityListFilter, access database.RBACListAccess) (int, error) {
	if !cacheable(filter, access) {
		return c.durable.CountVulnerabilitiesForAccess(filter, access)
	}
	key := filterKey("count", 0, 0, filter, access)
	if v, ok := c.lookup(key); ok {
		return v.(int), nil
	}
	n, err := c.durable.CountVulnerabilitiesForAccess(filter, access)
	if err != nil {
		return 0, err
	}
	c.store(key, n)
	return n, nil
}

// GetVulnerabilityStatsForAccess serves stats from the hot backend when the read
// is cacheable, reading through on a miss.
func (c *Cached) GetVulnerabilityStatsForAccess(filter database.VulnerabilityListFilter, access database.RBACListAccess) (map[string]interface{}, error) {
	if !cacheable(filter, access) {
		return c.durable.GetVulnerabilityStatsForAccess(filter, access)
	}
	key := filterKey("stats", 0, 0, filter, access)
	if v, ok := c.lookup(key); ok {
		return v.(map[string]interface{}), nil
	}
	stats, err := c.durable.GetVulnerabilityStatsForAccess(filter, access)
	if err != nil {
		return nil, err
	}
	c.store(key, stats)
	return stats, nil
}

// GetVulnerabilityFilterOptionsForAccess serves filter options from the hot
// backend when the access scope is unscoped, reading through on a miss.
func (c *Cached) GetVulnerabilityFilterOptionsForAccess(access database.RBACListAccess) (map[string][]string, error) {
	if access.Scope != database.RBACScopeAll {
		return c.durable.GetVulnerabilityFilterOptionsForAccess(access)
	}
	key := filterKey("options", 0, 0, database.VulnerabilityListFilter{}, access)
	if v, ok := c.lookup(key); ok {
		return copyOptions(v.(map[string][]string)), nil
	}
	opts, err := c.durable.GetVulnerabilityFilterOptionsForAccess(access)
	if err != nil {
		return nil, err
	}
	c.store(key, opts)
	return copyOptions(opts), nil
}

// copyVulnerability returns an independent copy so a caller can never mutate a
// value the hot backend still holds. Vulnerability has only value fields, so a
// shallow struct copy is a full deep copy.
func copyVulnerability(v *database.Vulnerability) *database.Vulnerability {
	if v == nil {
		return nil
	}
	c := *v
	return &c
}

func copyVulnerabilities(in []*database.Vulnerability) []*database.Vulnerability {
	if in == nil {
		return nil
	}
	out := make([]*database.Vulnerability, len(in))
	for i, v := range in {
		out[i] = copyVulnerability(v)
	}
	return out
}

func copyOptions(in map[string][]string) map[string][]string {
	if in == nil {
		return nil
	}
	out := make(map[string][]string, len(in))
	for k, v := range in {
		cp := make([]string, len(v))
		copy(cp, v)
		out[k] = cp
	}
	return out
}
