package traffic

import (
	"context"
	"sort"
	"sync"
)

// Store persists recorded exchanges. A store is the durability seam: the
// recorder writes through it, and the API, the MCP tools and the CLI read from
// it. The interface is small so a durable backend (the SQLite store in
// internal/database) and the in-memory backend below are interchangeable.
type Store interface {
	// Record appends one exchange, stamping nothing (the caller sets the id and
	// time) and honoring the store's own retention.
	Record(ctx context.Context, e *Exchange) error
	// Get returns the exchange with this id.
	Get(ctx context.Context, id string) (*Exchange, bool, error)
	// List returns the exchanges matching f, newest first.
	List(ctx context.Context, f Filter) ([]*Exchange, error)
	// Delete removes one exchange, reporting whether it existed.
	Delete(ctx context.Context, id string) (bool, error)
	// Clear removes every exchange, returning how many were removed.
	Clear(ctx context.Context) (int, error)
	// Count returns the number of stored exchanges.
	Count(ctx context.Context) (int, error)
}

// MemoryStore is an in-process Store. It exists for tests and for a deployment
// that wants the recorder without durability; it applies the same bounded
// retention as a durable store.
type MemoryStore struct {
	mu        sync.Mutex
	exchanges []*Exchange
	max       int
}

// NewMemoryStore returns an in-memory store bounded to max exchanges (<= 0 means
// the package default).
func NewMemoryStore(limit int) *MemoryStore {
	if limit <= 0 {
		limit = DefaultMaxExchanges
	}
	return &MemoryStore{max: limit}
}

// Record implements Store.
func (m *MemoryStore) Record(_ context.Context, e *Exchange) error {
	if e == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *e
	m.exchanges = append(m.exchanges, &cp)
	if len(m.exchanges) > m.max {
		drop := len(m.exchanges) - m.max
		m.exchanges = append([]*Exchange(nil), m.exchanges[drop:]...)
	}
	return nil
}

// Get implements Store.
func (m *MemoryStore) Get(_ context.Context, id string) (*Exchange, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, e := range m.exchanges {
		if e.ID == id {
			cp := *e
			return &cp, true, nil
		}
	}
	return nil, false, nil
}

// List implements Store.
func (m *MemoryStore) List(_ context.Context, f Filter) ([]*Exchange, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*Exchange, 0, len(m.exchanges))
	for _, e := range m.exchanges {
		if f.Matches(e) {
			cp := *e
			out = append(out, &cp)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID > out[j].ID
		}
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return window(out, f), nil
}

// Delete implements Store.
func (m *MemoryStore) Delete(_ context.Context, id string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, e := range m.exchanges {
		if e.ID == id {
			m.exchanges = append(m.exchanges[:i], m.exchanges[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}

// Clear implements Store.
func (m *MemoryStore) Clear(_ context.Context) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := len(m.exchanges)
	m.exchanges = nil
	return n, nil
}

// Count implements Store.
func (m *MemoryStore) Count(_ context.Context) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.exchanges), nil
}

// window applies the filter's limit/offset to an already-matched, ordered set.
func window(exchanges []*Exchange, f Filter) []*Exchange {
	if f.Offset > 0 {
		if f.Offset >= len(exchanges) {
			return nil
		}
		exchanges = exchanges[f.Offset:]
	}
	if f.Limit > 0 && f.Limit < len(exchanges) {
		exchanges = exchanges[:f.Limit]
	}
	return exchanges
}
