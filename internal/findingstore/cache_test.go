package findingstore

import (
	"fmt"
	"sync"
	"testing"

	"kestrel/internal/config"
	"kestrel/internal/database"
)

// fakeStore is a durable backend whose reads are counted, so a test can tell a
// hot-backend hit from a read-through.
type fakeStore struct {
	mu     sync.Mutex
	items  map[string]*database.Vulnerability
	order  []string
	reads  int
	writes int
	err    error
}

func newFakeStore() *fakeStore {
	return &fakeStore{items: map[string]*database.Vulnerability{}}
}

func (f *fakeStore) CreateVulnerability(v *database.Vulnerability) (*database.Vulnerability, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	f.writes++
	c := *v
	if c.ID == "" {
		c.ID = fmt.Sprintf("v%d", len(f.items)+1)
	}
	f.items[c.ID] = &c
	f.order = append(f.order, c.ID)
	return &c, nil
}

func (f *fakeStore) GetVulnerability(id string) (*database.Vulnerability, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reads++
	if f.err != nil {
		return nil, f.err
	}
	v, ok := f.items[id]
	if !ok {
		return nil, fmt.Errorf("vulnerability not found")
	}
	c := *v
	return &c, nil
}

func (f *fakeStore) ListVulnerabilities(limit, offset int, filter database.VulnerabilityListFilter) ([]*database.Vulnerability, error) {
	return f.ListVulnerabilitiesForAccess(limit, offset, filter, database.RBACListAccess{Scope: database.RBACScopeAll})
}

func (f *fakeStore) ListVulnerabilitiesForAccess(limit, offset int, filter database.VulnerabilityListFilter, access database.RBACListAccess) ([]*database.Vulnerability, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	f.reads++
	var out []*database.Vulnerability
	for _, id := range f.order {
		out = append(out, f.items[id])
	}
	if offset > len(out) {
		return []*database.Vulnerability{}, nil
	}
	out = out[offset:]
	if limit < len(out) {
		out = out[:limit]
	}
	return out, nil
}

func (f *fakeStore) CountVulnerabilities(filter database.VulnerabilityListFilter) (int, error) {
	return f.CountVulnerabilitiesForAccess(filter, database.RBACListAccess{Scope: database.RBACScopeAll})
}

func (f *fakeStore) CountVulnerabilitiesForAccess(filter database.VulnerabilityListFilter, access database.RBACListAccess) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return 0, f.err
	}
	f.reads++
	return len(f.items), nil
}

func (f *fakeStore) UpdateVulnerability(id string, v *database.Vulnerability) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	f.writes++
	c := *v
	f.items[id] = &c
	return nil
}

func (f *fakeStore) DeleteVulnerability(id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	f.writes++
	delete(f.items, id)
	return nil
}

func (f *fakeStore) DeleteVulnerabilitiesByFilterForAccess(filter database.VulnerabilityListFilter, access database.RBACListAccess) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return 0, f.err
	}
	f.writes++
	n := int64(len(f.items))
	f.items = map[string]*database.Vulnerability{}
	f.order = nil
	return n, nil
}

func (f *fakeStore) GetVulnerabilityStatsForAccess(filter database.VulnerabilityListFilter, access database.RBACListAccess) (map[string]interface{}, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	f.reads++
	return map[string]interface{}{"total": len(f.items)}, nil
}

func (f *fakeStore) GetVulnerabilityFilterOptionsForAccess(access database.RBACListAccess) (map[string][]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	f.reads++
	return map[string][]string{"severity": {"high"}}, nil
}

func (f *fakeStore) readCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reads
}

func TestCachedServesRepeatedReadsFromHotBackend(t *testing.T) {
	durable := newFakeStore()
	if _, err := durable.CreateVulnerability(&database.Vulnerability{ID: "v1", Severity: "high"}); err != nil {
		t.Fatal(err)
	}
	c := NewCached(durable, 0)

	for i := 0; i < 3; i++ {
		if _, err := c.GetVulnerability("v1"); err != nil {
			t.Fatalf("get: %v", err)
		}
	}
	if got := durable.readCount(); got != 1 {
		t.Fatalf("durable reads = %d, want 1 (two should be hot-backend hits)", got)
	}
	hits, misses, entries := c.CacheStats()
	if hits != 2 || misses != 1 || entries != 1 {
		t.Fatalf("stats = hits %d misses %d entries %d, want 2/1/1", hits, misses, entries)
	}
}

func TestCachedWriteInvalidatesHotBackend(t *testing.T) {
	durable := newFakeStore()
	if _, err := durable.CreateVulnerability(&database.Vulnerability{ID: "v1", Title: "old", Severity: "low"}); err != nil {
		t.Fatal(err)
	}
	c := NewCached(durable, 0)

	got, err := c.GetVulnerability("v1")
	if err != nil {
		t.Fatal(err)
	}
	if got.Title != "old" {
		t.Fatalf("title = %q, want old", got.Title)
	}

	if err := c.UpdateVulnerability("v1", &database.Vulnerability{ID: "v1", Title: "new", Severity: "high"}); err != nil {
		t.Fatal(err)
	}
	got, err = c.GetVulnerability("v1")
	if err != nil {
		t.Fatal(err)
	}
	if got.Title != "new" {
		t.Fatalf("after update title = %q, want new (a stale read served the pre-write value)", got.Title)
	}
}

func TestCachedCreateInvalidatesList(t *testing.T) {
	durable := newFakeStore()
	c := NewCached(durable, 0)

	list, err := c.ListVulnerabilitiesForAccess(100, 0, database.VulnerabilityListFilter{}, database.RBACListAccess{Scope: database.RBACScopeAll})
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 0 {
		t.Fatalf("empty store listed %d findings", len(list))
	}
	if _, err := c.CreateVulnerability(&database.Vulnerability{Severity: "high"}); err != nil {
		t.Fatal(err)
	}
	list, err = c.ListVulnerabilitiesForAccess(100, 0, database.VulnerabilityListFilter{}, database.RBACListAccess{Scope: database.RBACScopeAll})
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 {
		t.Fatalf("after create the list has %d findings, want 1 (stale empty result)", len(list))
	}
}

func TestCachedDoesNotMemoizeErrors(t *testing.T) {
	durable := newFakeStore()
	durable.err = fmt.Errorf("boom")
	c := NewCached(durable, 0)

	for i := 0; i < 2; i++ {
		if _, err := c.GetVulnerability("v1"); err == nil {
			t.Fatal("an error was swallowed")
		}
	}
	if got := durable.readCount(); got != 2 {
		t.Fatalf("durable reads = %d, want 2 (an error must not be memoized)", got)
	}
}

func TestCachedBypassesUncacheableReads(t *testing.T) {
	durable := newFakeStore()
	if _, err := durable.CreateVulnerability(&database.Vulnerability{ID: "v1", Severity: "high"}); err != nil {
		t.Fatal(err)
	}
	c := NewCached(durable, 0)

	scoped := database.RBACListAccess{UserID: "u1", Scope: "self"}
	for i := 0; i < 2; i++ {
		if _, err := c.ListVulnerabilitiesForAccess(100, 0, database.VulnerabilityListFilter{}, scoped); err != nil {
			t.Fatal(err)
		}
	}
	taskScoped := database.VulnerabilityListFilter{TaskID: "t1"}
	for i := 0; i < 2; i++ {
		if _, err := c.ListVulnerabilitiesForAccess(100, 0, taskScoped, database.RBACListAccess{Scope: database.RBACScopeAll}); err != nil {
			t.Fatal(err)
		}
	}
	if got := durable.readCount(); got != 4 {
		t.Fatalf("durable reads = %d, want 4 (scoped and task-scoped reads must not be cached)", got)
	}
}

func TestCachedReturnsIndependentCopies(t *testing.T) {
	durable := newFakeStore()
	if _, err := durable.CreateVulnerability(&database.Vulnerability{ID: "v1", Title: "keep", Severity: "high"}); err != nil {
		t.Fatal(err)
	}
	c := NewCached(durable, 0)

	first, err := c.GetVulnerability("v1")
	if err != nil {
		t.Fatal(err)
	}
	first.Title = "mutated"
	second, err := c.GetVulnerability("v1")
	if err != nil {
		t.Fatal(err)
	}
	if second.Title != "keep" {
		t.Fatalf("a caller's mutation leaked into the hot backend: title = %q", second.Title)
	}
}

func TestCachedBoundDropsRatherThanGrows(t *testing.T) {
	durable := newFakeStore()
	c := NewCached(durable, 4)
	for i := 0; i < 10; i++ {
		id := fmt.Sprintf("v%d", i)
		if _, err := c.CreateVulnerability(&database.Vulnerability{ID: id, Severity: "high"}); err != nil {
			t.Fatal(err)
		}
		if _, err := c.GetVulnerability(id); err != nil {
			t.Fatal(err)
		}
	}
	_, _, entries := c.CacheStats()
	if entries > 4 {
		t.Fatalf("hot backend holds %d entries, over the bound of 4", entries)
	}
}

func TestInvalidateDropsHotBackend(t *testing.T) {
	durable := newFakeStore()
	if _, err := durable.CreateVulnerability(&database.Vulnerability{ID: "v1", Severity: "high"}); err != nil {
		t.Fatal(err)
	}
	store := Open(&config.Config{Findings: config.FindingsConfig{Cache: true}}, durable)
	if _, err := store.GetVulnerability("v1"); err != nil {
		t.Fatal(err)
	}
	c, ok := store.(*Cached)
	if !ok {
		t.Fatal("Open with findings.cache did not return the cached store")
	}
	Invalidate(store)
	if _, _, entries := c.CacheStats(); entries != 0 {
		t.Fatalf("Invalidate left %d entries", entries)
	}
	// Invalidate on a plain durable store and on nil must be safe.
	Invalidate(durable)
	Invalidate(nil)
}

func TestOpenSelectsBackend(t *testing.T) {
	durable := newFakeStore()
	if got := Open(nil, durable); got != Store(durable) {
		t.Fatal("a nil config must yield the durable store")
	}
	if got := Open(&config.Config{}, durable); got != Store(durable) {
		t.Fatal("cache off must yield the durable store")
	}
	if _, ok := Open(&config.Config{Findings: config.FindingsConfig{Cache: true}}, durable).(*Cached); !ok {
		t.Fatal("cache on must yield the cached store")
	}
	if Open(nil, nil) != nil {
		t.Fatal("a nil durable store must yield nil")
	}
}

func TestCachedConcurrentUse(t *testing.T) {
	durable := newFakeStore()
	c := NewCached(durable, 64)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			id := fmt.Sprintf("v%d", i%4)
			_, _ = c.CreateVulnerability(&database.Vulnerability{ID: id, Severity: "high"})
			_, _ = c.GetVulnerability(id)
			_, _ = c.ListVulnerabilitiesForAccess(10, 0, database.VulnerabilityListFilter{}, database.RBACListAccess{Scope: database.RBACScopeAll})
			_, _ = c.CountVulnerabilities(database.VulnerabilityListFilter{})
		}(i)
	}
	wg.Wait()
}
