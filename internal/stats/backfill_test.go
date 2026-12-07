package stats

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

// fakeSource serves events from memory, as the logs would. failAfter >
// 0 fails the Events call after that many have succeeded.
type fakeSource struct {
	events    []Event
	finished  map[int]time.Time // index → when the call finished; default: Time
	calls     *int
	failAfter int
}

func (f fakeSource) Oldest(context.Context) (time.Time, bool, error) {
	if len(f.events) == 0 {
		return time.Time{}, false, nil
	}
	oldest := f.events[0].Time
	for _, e := range f.events {
		if e.Time.Before(oldest) {
			oldest = e.Time
		}
	}
	return oldest, true, nil
}

func (f fakeSource) Events(_ context.Context, from, to, until time.Time) ([]Event, error) {
	if f.calls != nil {
		if f.failAfter > 0 && *f.calls >= f.failAfter {
			return nil, errors.New("bifrost unavailable")
		}
		*f.calls++
	}
	var out []Event
	for i, e := range f.events {
		fin := e.Time
		if t, ok := f.finished[i]; ok {
			fin = t
		}
		if !e.Time.Before(from) && e.Time.Before(to) && fin.Before(until) {
			out = append(out, e)
		}
	}
	return out, nil
}

func TestBackfill_FillsHistoryOnce(t *testing.T) {
	c := &clock{t: t0}
	s := openTest(t, filepath.Join(t.TempDir(), "stats.db"), c)

	var events []Event
	for d := 1; d <= 10; d++ {
		events = append(events, call(t0.Add(-time.Duration(d)*24*time.Hour+time.Hour), "coder", "alice", "sonnet", 1, 10))
	}
	// A call in flight at boot: it started before the store did and
	// finished after, so the hooks recorded it live. The backfill must
	// leave it out.
	inflight := call(t0.Add(-time.Minute), "coder", "alice", "sonnet", 100, 10)
	events = append(events, inflight)
	src := fakeSource{events: events, finished: map[int]time.Time{len(events) - 1: t0.Add(time.Minute)}}
	s.Record(inflight) // what the hook did

	if err := s.Backfill(context.Background(), src); err != nil {
		t.Fatal(err)
	}
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	if !s.CoveredFrom().IsZero() {
		t.Fatalf("after a full backfill CoveredFrom = %s, want zero", s.CoveredFrom())
	}
	c.set(t0.Add(2 * time.Minute))
	rows, err := s.Query(context.Background(), Query{Start: t0.Add(-30 * 24 * time.Hour), End: c.now()})
	if err != nil {
		t.Fatal(err)
	}
	if got := total(rows); got.Requests != 11 || !near(got.Cost, 110) {
		t.Fatalf("after backfill = %d requests $%v, want 11 and $110 (the in-flight call once)", got.Requests, got.Cost)
	}

	// A second run is a no-op.
	if err := s.Backfill(context.Background(), src); err != nil {
		t.Fatal(err)
	}
	rows, _ = s.Query(context.Background(), Query{Start: t0.Add(-30 * 24 * time.Hour), End: c.now()})
	if got := total(rows); got.Requests != 11 {
		t.Fatalf("second backfill double-counted: %d requests", got.Requests)
	}
}

func TestBackfill_ResumesAfterFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "stats.db")
	c := &clock{t: t0}
	s, err := open(path, c.now)
	if err != nil {
		t.Fatal(err)
	}
	var events []Event
	for d := 1; d <= 6; d++ {
		events = append(events, call(t0.Add(-time.Duration(d)*24*time.Hour+time.Hour), "coder", "alice", "sonnet", 1, 10))
	}
	calls := 0
	err = s.Backfill(context.Background(), fakeSource{events: events, calls: &calls, failAfter: 3})
	if err == nil {
		t.Fatal("want the failure surfaced")
	}
	// Three days done: windows inside them answer, older ones do not.
	if _, err := s.Query(context.Background(), Query{Start: t0.Add(-2 * 24 * time.Hour), End: t0}); err != nil {
		t.Fatalf("2-day window after 3 days backfilled: %v", err)
	}
	if _, err := s.Query(context.Background(), Query{Start: t0.Add(-5 * 24 * time.Hour), End: t0}); !errors.Is(err, ErrNotCovered) {
		t.Fatalf("5-day window after 3 days backfilled: err = %v, want ErrNotCovered", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	// Restart (later): it resumes from where it stopped, with the first
	// boot's cut-over, and counts every day once.
	c.set(t0.Add(time.Hour))
	s = openTest(t, path, c)
	if err := s.Backfill(context.Background(), fakeSource{events: events}); err != nil {
		t.Fatal(err)
	}
	rows, err := s.Query(context.Background(), Query{Start: t0.Add(-10 * 24 * time.Hour), End: c.now()})
	if err != nil {
		t.Fatal(err)
	}
	if got := total(rows); got.Requests != 6 {
		t.Fatalf("after resume = %d requests, want 6", got.Requests)
	}
}
