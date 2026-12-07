package stats

import (
	"context"
	"errors"
	"math"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// clock is a settable now for the store.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) set(t time.Time) {
	c.mu.Lock()
	c.t = t
	c.mu.Unlock()
}

func openTest(t *testing.T, path string, c *clock) *Store {
	t.Helper()
	s, err := open(path, c.now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// markComplete says the store holds everything (as a finished backfill
// would) so a test can query any window.
func markComplete(t *testing.T, s *Store) {
	t.Helper()
	if err := s.Backfill(context.Background(), fakeSource{}); err != nil {
		t.Fatal(err)
	}
}

func call(at time.Time, agent, user, model string, cost float64, tokens int64) Event {
	return Event{
		Time:  at,
		Dims:  Dims{Agent: agent, User: user, Provider: "anthropic", Model: model},
		Usage: Usage{Requests: 1, Cost: cost, PromptTokens: tokens / 2, CompletionTokens: tokens / 2, TotalTokens: tokens},
	}
}

func total(rows []Row) Usage {
	var u Usage
	for _, r := range rows {
		u.add(r.Usage)
	}
	return u
}

func near(a, b float64) bool { return math.Abs(a-b) < 1e-9 }

var t0 = time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

func TestStore_RecordFlushQuery(t *testing.T) {
	c := &clock{t: t0}
	s := openTest(t, filepath.Join(t.TempDir(), "stats.db"), c)
	markComplete(t, s)

	// Spread over two days: some calls only minute/hour buckets can
	// place, some whole days.
	for i := 0; i < 48*60; i += 7 {
		at := t0.Add(-time.Duration(i) * time.Minute)
		agent := "coder"
		if i%2 == 0 {
			agent = "search"
		}
		s.Record(call(at, agent, "alice", "sonnet", 0.01, 100))
	}
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	c.set(t0.Add(30 * time.Second))

	rows, err := s.Query(context.Background(), Query{Start: t0.Add(-24 * time.Hour), End: c.now()})
	if err != nil {
		t.Fatal(err)
	}
	var want int64
	for i := 0; i < 48*60; i += 7 {
		if i <= 24*60 {
			want++
		}
	}
	got := total(rows)
	if got.Requests != want || !near(got.Cost, float64(want)*0.01) || got.TotalTokens != want*100 {
		t.Fatalf("24h = %+v, want %d requests", got, want)
	}

	// Filter by agent.
	rows, err = s.Query(context.Background(), Query{
		Start: t0.Add(-48 * time.Hour), End: c.now(), Filter: Dims{Agent: "coder"}, Group: []Field{Agent},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.Agent != "coder" {
			t.Fatalf("filter leaked %+v", r)
		}
	}
	if total(rows).Requests == 0 {
		t.Fatal("no coder rows")
	}
}

func TestStore_QueryBuckets(t *testing.T) {
	c := &clock{t: t0}
	s := openTest(t, filepath.Join(t.TempDir(), "stats.db"), c)
	markComplete(t, s)
	s.Record(call(t0.Add(-90*time.Minute), "coder", "alice", "sonnet", 1, 10))
	s.Record(call(t0.Add(-80*time.Minute), "coder", "alice", "sonnet", 2, 10))
	s.Record(call(t0.Add(-10*time.Minute), "coder", "alice", "sonnet", 4, 10))
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	rows, err := s.Query(context.Background(), Query{Start: t0.Add(-3 * time.Hour), End: t0, Bucket: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	got := map[time.Time]float64{}
	for _, r := range rows {
		got[r.Bucket] += r.Cost
	}
	want := map[time.Time]float64{t0.Add(-2 * time.Hour): 3, t0.Add(-time.Hour): 4}
	if len(got) != len(want) {
		t.Fatalf("buckets = %v, want %v", got, want)
	}
	for b, v := range want {
		if !near(got[b], v) {
			t.Fatalf("bucket %s = %v, want %v (all %v)", b, got[b], v, got)
		}
	}
	if _, err := s.Query(context.Background(), Query{Start: t0.Add(-time.Hour), End: t0, Bucket: 90 * time.Second}); err == nil {
		t.Fatal("a bucket that is not whole minutes must be refused")
	}
}

func TestStore_NotCoveredBeforeItStarted(t *testing.T) {
	c := &clock{t: t0}
	s := openTest(t, filepath.Join(t.TempDir(), "stats.db"), c)
	c.set(t0.Add(time.Hour))
	if _, err := s.Query(context.Background(), Query{Start: t0.Add(-time.Hour), End: c.now()}); !errors.Is(err, ErrNotCovered) {
		t.Fatalf("window before the store began: err = %v, want ErrNotCovered", err)
	}
	if _, err := s.Query(context.Background(), Query{Start: t0.Add(time.Minute), End: c.now()}); err != nil {
		t.Fatalf("window after the store began: %v", err)
	}
}

func TestStore_SurvivesReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "stats.db")
	c := &clock{t: t0}
	s, err := open(path, c.now)
	if err != nil {
		t.Fatal(err)
	}
	markComplete(t, s)
	s.Record(call(t0.Add(-time.Minute), "coder", "alice", "sonnet", 0.5, 10))
	if err := s.Close(); err != nil { // Close flushes
		t.Fatal(err)
	}

	c.set(t0.Add(time.Hour))
	s = openTest(t, path, c)
	if !s.CoveredFrom().IsZero() && s.CoveredFrom().After(t0.Add(-24*time.Hour)) {
		t.Fatalf("a finished backfill must survive a restart, covered from %s", s.CoveredFrom())
	}
	rows, err := s.Query(context.Background(), Query{Start: t0.Add(-24 * time.Hour), End: c.now()})
	if err != nil {
		t.Fatal(err)
	}
	if got := total(rows); got.Requests != 1 || !near(got.Cost, 0.5) {
		t.Fatalf("after reopen = %+v", got)
	}
}

func TestStore_PrunesPastRetention(t *testing.T) {
	c := &clock{t: t0}
	s := openTest(t, filepath.Join(t.TempDir(), "stats.db"), c)
	markComplete(t, s)
	s.Record(call(t0, "coder", "alice", "sonnet", 1, 10))
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	c.set(t0.Add(72 * time.Hour)) // past minute retention
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	var minutes, hours, days int
	for res, n := range map[int64]*int{60: &minutes, 3600: &hours, 86400: &days} {
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM usage WHERE res = ?`, res).Scan(n); err != nil {
			t.Fatal(err)
		}
	}
	if minutes != 0 || hours != 1 || days != 1 {
		t.Fatalf("after 72h: minute=%d hour=%d day=%d rows, want 0/1/1", minutes, hours, days)
	}
	var runMinutes int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM run_usage WHERE res = 60`).Scan(&runMinutes); err != nil {
		t.Fatal(err)
	}
	if runMinutes != 0 {
		t.Fatalf("after 72h: %d run_usage minute rows, want 0", runMinutes)
	}
	// The call is still counted, from hours and days.
	rows, err := s.Query(context.Background(), Query{Start: t0.Add(-time.Hour), End: c.now()})
	if err != nil {
		t.Fatal(err)
	}
	if total(rows).Requests != 1 {
		t.Fatalf("pruned minutes lost the call: %+v", total(rows))
	}
}

// The point of the store: a busy window is counted in full, with no
// row ceiling (the log path stops at 200k rows).
func TestStore_NoRowCeiling(t *testing.T) {
	c := &clock{t: t0}
	s := openTest(t, filepath.Join(t.TempDir(), "stats.db"), c)
	markComplete(t, s)
	const n = 250_000
	span := 30 * 24 * time.Hour
	for i := 0; i < n; i++ {
		at := t0.Add(-span + span/n*time.Duration(i))
		s.Record(call(at, []string{"a", "b", "c"}[i%3], "alice", "sonnet", 0.001, 10))
	}
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	rows, err := s.Query(context.Background(), Query{Start: t0.Add(-span), End: t0})
	if err != nil {
		t.Fatal(err)
	}
	took := time.Since(start)
	if got := total(rows); got.Requests != n || !near(got.Cost, n*0.001) {
		t.Fatalf("30d = %d requests $%.3f, want %d $%.3f", got.Requests, got.Cost, n, n*0.001)
	}
	t.Logf("30d over %d calls: %d rows in %s", n, len(rows), took)
}

// run_usage keeps each run's calls apart, with when its first and last
// call started, across every resolution a window is read from.
func TestStore_Runs(t *testing.T) {
	c := &clock{t: t0}
	s := openTest(t, filepath.Join(t.TempDir(), "stats.db"), c)
	markComplete(t, s)

	run := func(at time.Time, id, agent, user, model string, cost float64) Event {
		e := call(at, agent, user, model, cost, 10)
		e.Run = id
		return e
	}
	// r1 spans three days and two models; r2 is one call; the bare
	// call has no run.
	r1First := t0.Add(-70*time.Hour - 30*time.Second)
	r1Last := t0.Add(-90 * time.Second)
	for _, e := range []Event{
		run(r1First, "r1", "coder", "alice", "sonnet", 1),
		run(t0.Add(-30*time.Hour), "r1", "coder", "alice", "haiku", 2),
		run(r1Last, "r1", "coder", "alice", "sonnet", 4),
		run(t0.Add(-10*time.Minute), "r2", "search", "bob", "gpt", 8),
		call(t0.Add(-5*time.Minute), "coder", "alice", "sonnet", 16, 10),
	} {
		s.Record(e)
	}
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}

	sum := func(rows []RunRow) map[string]Usage {
		out := map[string]Usage{}
		for _, r := range rows {
			u := out[r.Run]
			u.add(r.Usage)
			out[r.Run] = u
		}
		return out
	}

	// Three days: day buckets inside, hours and minutes at the edges.
	rows, err := s.Runs(context.Background(), RunQuery{Start: t0.Add(-72 * time.Hour), End: t0, Agent: "coder"})
	if err != nil {
		t.Fatal(err)
	}
	got := sum(rows)
	if len(got) != 2 || got["r1"].Requests != 3 || !near(got["r1"].Cost, 7) || got[""].Requests != 1 || !near(got[""].Cost, 16) {
		t.Fatalf("coder's runs over 72h = %+v", got)
	}
	var first, last time.Time
	models := map[string]int64{}
	for _, r := range rows {
		if r.Run != "r1" {
			continue
		}
		models[r.Model] += r.Requests
		if first.IsZero() || r.First.Before(first) {
			first = r.First
		}
		if r.Last.After(last) {
			last = r.Last
		}
	}
	if !first.Equal(r1First) || !last.Equal(r1Last) {
		t.Fatalf("r1 seen %s..%s, want %s..%s", first, last, r1First, r1Last)
	}
	if models["sonnet"] != 2 || models["haiku"] != 1 {
		t.Fatalf("r1 models = %v", models)
	}

	// The last hour, one user: minute buckets only.
	rows, err = s.Runs(context.Background(), RunQuery{Start: t0.Add(-time.Hour), End: t0, User: "bob"})
	if err != nil {
		t.Fatal(err)
	}
	if got := sum(rows); len(got) != 1 || got["r2"].Requests != 1 || !near(got["r2"].Cost, 8) {
		t.Fatalf("bob's last hour = %+v", got)
	}

	if _, err := s.Runs(context.Background(), RunQuery{Start: time.Time{}.Add(time.Hour), End: t0}); err != nil {
		t.Fatalf("a complete store answers any window: %v", err)
	}
}
