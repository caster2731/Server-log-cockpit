package store

import (
	"path/filepath"
	"sync"
	"time"
)

// Manager caches datasets by pattern so repeated queries against the same
// file reuse the parsed data. Each Get refreshes the dataset from disk.
type Manager struct {
	mu   sync.Mutex
	max  int
	sets map[string]*entry
}

type entry struct {
	ready    chan struct{}
	ds       *Dataset
	err      error
	lastUsed time.Time
}

// NewManager keeps at most max datasets in memory.
func NewManager(max int) *Manager {
	return &Manager{max: max, sets: make(map[string]*entry)}
}

// Get returns the dataset for pattern, loading it on first use and picking up
// appended lines afterwards.
func (m *Manager) Get(pattern string) (*Dataset, error) {
	key := filepath.Clean(pattern)
	m.mu.Lock()
	e, ok := m.sets[key]
	if ok {
		e.lastUsed = time.Now()
		m.mu.Unlock()
		<-e.ready
		if e.err != nil {
			m.forget(key, e)
			return nil, e.err
		}
		if _, _, err := e.ds.Refresh(); err != nil {
			m.forget(key, e)
			return nil, err
		}
		return e.ds, nil
	}
	e = &entry{ready: make(chan struct{}), lastUsed: time.Now()}
	m.sets[key] = e
	m.evictLocked()
	m.mu.Unlock()

	e.ds, e.err = Open(key)
	close(e.ready)
	if e.err != nil {
		m.forget(key, e)
		return nil, e.err
	}
	return e.ds, nil
}

func (m *Manager) forget(key string, e *entry) {
	m.mu.Lock()
	if m.sets[key] == e {
		delete(m.sets, key)
	}
	m.mu.Unlock()
}

func (m *Manager) evictLocked() {
	for len(m.sets) > m.max {
		var oldKey string
		var old *entry
		for k, e := range m.sets {
			if old == nil || e.lastUsed.Before(old.lastUsed) {
				oldKey, old = k, e
			}
		}
		delete(m.sets, oldKey)
	}
}
