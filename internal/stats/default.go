package stats

import (
	"context"
	"sync"
)

// The process-wide store, like tlog's: main.Init opens it, the hooks
// record to it, the admin API reads it. A plugin that never called Init
// (unit tests of other packages) records nothing and reads nil.

var (
	defMu sync.RWMutex
	def   *Store
)

// Init opens the process-wide store at path. On error nothing is
// installed: calls are not recorded and the endpoints read the logs, as
// before the store existed.
func Init(path string) error {
	s, err := Open(path)
	if err != nil {
		return err
	}
	SetDefault(s)
	return nil
}

// Default returns the process-wide store, or nil.
func Default() *Store {
	defMu.RLock()
	defer defMu.RUnlock()
	return def
}

// SetDefault replaces the process-wide store (tests, and Init).
func SetDefault(s *Store) {
	defMu.Lock()
	def = s
	defMu.Unlock()
}

// Record adds one call to the process-wide store, if there is one.
func Record(e Event) {
	if s := Default(); s != nil {
		s.Record(e)
	}
}

// Backfill runs Store.Backfill on the process-wide store, if there is
// one.
func Backfill(ctx context.Context, src Source) error {
	if s := Default(); s != nil {
		return s.Backfill(ctx, src)
	}
	return nil
}

// Close closes the process-wide store and clears it.
func Close() error {
	defMu.Lock()
	s := def
	def = nil
	defMu.Unlock()
	if s == nil {
		return nil
	}
	return s.Close()
}
