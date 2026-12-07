package stats

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	// mattn/go-sqlite3 MUST be the version bifrost-http links (see
	// framework/go.mod in the bifrost release matching BIFROST_VERSION):
	// Go's plugin loader rejects a package that differs from the host's.
	// Bump in lockstep with BIFROST_VERSION, like go-redis.
	_ "github.com/mattn/go-sqlite3"

	"github.com/stakwork/mothership/internal/pluginlog"
)

// Dims is what a rollup is broken down by. An empty field is a call
// that carried no value for it (no x-bf-dim-agent-name, say).
type Dims struct {
	Agent    string
	User     string
	Provider string
	Model    string
}

// Usage is what a rollup sums.
type Usage struct {
	Requests         int64
	Errors           int64
	Cost             float64
	PromptTokens     int64
	CompletionTokens int64
	TotalTokens      int64
}

func (u *Usage) add(o Usage) {
	u.Requests += o.Requests
	u.Errors += o.Errors
	u.Cost += o.Cost
	u.PromptTokens += o.PromptTokens
	u.CompletionTokens += o.CompletionTokens
	u.TotalTokens += o.TotalTokens
}

// Event is one finished call. Time is when the call started, the
// timestamp Bifrost gives its log row, so a rollup and the logs put a
// call in the same bucket. Run is the call's run id, empty when it
// carried none.
type Event struct {
	Time time.Time
	Run  string
	Dims
	Usage
}

// runKey is one row of run_usage: a minute of one run's calls by one
// agent and user to one model. A call with no run id has run "".
type runKey struct {
	minute int64
	run    string
	agent  string
	user   string
	model  string
}

// runSums is what run_usage sums, with the start of the earliest and
// latest call (unix nanoseconds) for a run's first and last seen.
type runSums struct {
	Usage
	first, last int64
}

func (r *runSums) add(o runSums) {
	r.Usage.add(o.Usage)
	if r.first == 0 || o.first < r.first {
		r.first = o.first
	}
	if o.last > r.last {
		r.last = o.last
	}
}

// batch is calls summed per minute, waiting to be written: into usage
// by Dims, and into run_usage by run.
type batch struct {
	usage map[minuteKey]*Usage
	runs  map[runKey]*runSums
}

func newBatch() batch {
	return batch{usage: map[minuteKey]*Usage{}, runs: map[runKey]*runSums{}}
}

func (b batch) empty() bool { return len(b.usage) == 0 && len(b.runs) == 0 }

func (b batch) add(e Event) {
	minute := floor(e.Time.Unix(), 60)
	k := minuteKey{minute: minute, Dims: e.Dims}
	if u := b.usage[k]; u != nil {
		u.add(e.Usage)
	} else {
		u := e.Usage
		b.usage[k] = &u
	}
	at := e.Time.UnixNano()
	b.addRun(runKey{minute, e.Run, e.Agent, e.User, e.Model}, runSums{Usage: e.Usage, first: at, last: at})
}

func (b batch) addRun(k runKey, r runSums) {
	if p := b.runs[k]; p != nil {
		p.add(r)
	} else {
		b.runs[k] = &r
	}
}

// merge adds o into b.
func (b batch) merge(o batch) {
	for k, u := range o.usage {
		if p := b.usage[k]; p != nil {
			p.add(*u)
		} else {
			b.usage[k] = u
		}
	}
	for k, r := range o.runs {
		b.addRun(k, *r)
	}
}

const (
	// flushEvery is how long a recorded call waits in memory before it
	// is written: the most a reader lags, and the most a crash loses.
	flushEvery = 2 * time.Second
	// pruneEvery rate-limits dropping buckets past their retention.
	pruneEvery = time.Hour
)

// Store is the rollup database. Safe for concurrent use.
type Store struct {
	db  *sql.DB
	now func() time.Time

	// started is when this process began recording; Backfill covers
	// what came before.
	started time.Time

	mu      sync.Mutex // guards pending and covered
	pending batch
	covered time.Time // the store answers windows starting at or after this

	writeMu   sync.Mutex // one writer at a time
	lastPrune time.Time

	stop chan struct{}
	done chan struct{}
}

type minuteKey struct {
	minute int64
	Dims
}

const schema = `
CREATE TABLE IF NOT EXISTS usage (
	res               INTEGER NOT NULL,
	bucket            INTEGER NOT NULL,
	agent             TEXT    NOT NULL,
	user_id           TEXT    NOT NULL,
	provider          TEXT    NOT NULL,
	model             TEXT    NOT NULL,
	requests          INTEGER NOT NULL,
	errors            INTEGER NOT NULL,
	cost              REAL    NOT NULL,
	prompt_tokens     INTEGER NOT NULL,
	completion_tokens INTEGER NOT NULL,
	total_tokens      INTEGER NOT NULL,
	PRIMARY KEY (res, bucket, agent, user_id, provider, model)
) WITHOUT ROWID;
-- The same calls per run, for the pages that list runs. run_id is ''
-- for calls with no run id, so a user's or an agent's totals are here
-- too. first_at and last_at are the start of the earliest and latest
-- call in the row, unix nanoseconds.
CREATE TABLE IF NOT EXISTS run_usage (
	res               INTEGER NOT NULL,
	bucket            INTEGER NOT NULL,
	run_id            TEXT    NOT NULL,
	agent             TEXT    NOT NULL,
	user_id           TEXT    NOT NULL,
	model             TEXT    NOT NULL,
	requests          INTEGER NOT NULL,
	errors            INTEGER NOT NULL,
	cost              REAL    NOT NULL,
	prompt_tokens     INTEGER NOT NULL,
	completion_tokens INTEGER NOT NULL,
	total_tokens      INTEGER NOT NULL,
	first_at          INTEGER NOT NULL,
	last_at           INTEGER NOT NULL,
	PRIMARY KEY (res, bucket, run_id, agent, user_id, model)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS run_usage_agent ON run_usage (res, agent, bucket);
CREATE INDEX IF NOT EXISTS run_usage_user  ON run_usage (res, user_id, bucket);
CREATE TABLE IF NOT EXISTS meta (
	key   TEXT PRIMARY KEY,
	value TEXT NOT NULL
) WITHOUT ROWID;
`

const upsert = `
INSERT INTO usage (res, bucket, agent, user_id, provider, model,
	requests, errors, cost, prompt_tokens, completion_tokens, total_tokens)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (res, bucket, agent, user_id, provider, model) DO UPDATE SET
	requests          = requests          + excluded.requests,
	errors            = errors            + excluded.errors,
	cost              = cost              + excluded.cost,
	prompt_tokens     = prompt_tokens     + excluded.prompt_tokens,
	completion_tokens = completion_tokens + excluded.completion_tokens,
	total_tokens      = total_tokens      + excluded.total_tokens`

const upsertRun = `
INSERT INTO run_usage (res, bucket, run_id, agent, user_id, model,
	requests, errors, cost, prompt_tokens, completion_tokens, total_tokens, first_at, last_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (res, bucket, run_id, agent, user_id, model) DO UPDATE SET
	requests          = requests          + excluded.requests,
	errors            = errors            + excluded.errors,
	cost              = cost              + excluded.cost,
	prompt_tokens     = prompt_tokens     + excluded.prompt_tokens,
	completion_tokens = completion_tokens + excluded.completion_tokens,
	total_tokens      = total_tokens      + excluded.total_tokens,
	first_at          = MIN(first_at, excluded.first_at),
	last_at           = MAX(last_at, excluded.last_at)`

// Meta keys.
const (
	metaStarted  = "started"  // unix seconds: when recording first began
	metaCursor   = "backfill" // unix seconds: backfill has covered [cursor, started)
	metaComplete = "complete" // unix seconds: backfill finished; everything since this is in
)

// Open opens (or creates) the store at path and starts its flusher.
func Open(path string) (*Store, error) {
	return open(path, time.Now)
}

func open(path string, now func() time.Time) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, fmt.Errorf("stats: %w", err)
	}
	dsn := "file:" + path + "?_journal_mode=WAL&_synchronous=NORMAL&_busy_timeout=5000&_cache_size=-32768"
	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
		return nil, fmt.Errorf("stats: open %s: %w", path, err)
	}
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("stats: schema: %w", err)
	}
	s := &Store{
		db:      db,
		now:     now,
		pending: newBatch(),
		stop:    make(chan struct{}),
		done:    make(chan struct{}),
	}
	if err := s.loadCoverage(); err != nil {
		db.Close()
		return nil, err
	}
	go s.loop()
	return s, nil
}

// loadCoverage reads (or, on first boot, writes) when recording began
// and how far back the store is complete.
func (s *Store) loadCoverage() error {
	m, err := s.meta()
	if err != nil {
		return err
	}
	started, ok := m[metaStarted]
	if !ok {
		started = s.now().Unix()
		if err := s.setMeta(nil, metaStarted, started); err != nil {
			return err
		}
	}
	s.started = time.Unix(started, 0)
	covered := started
	if c, ok := m[metaCursor]; ok {
		covered = c
	}
	if c, ok := m[metaComplete]; ok {
		covered = c
	}
	// A window may start inside the minute recording began.
	s.covered = time.Unix(ceil(covered, 60), 0)
	return nil
}

func (s *Store) meta() (map[string]int64, error) {
	rows, err := s.db.Query(`SELECT key, value FROM meta`)
	if err != nil {
		return nil, fmt.Errorf("stats: meta: %w", err)
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			out[k] = n
		}
	}
	return out, rows.Err()
}

type execer interface {
	Exec(query string, args ...any) (sql.Result, error)
}

func (s *Store) setMeta(tx execer, key string, v int64) error {
	if tx == nil {
		tx = s.db
	}
	_, err := tx.Exec(`INSERT INTO meta (key, value) VALUES (?, ?)
		ON CONFLICT (key) DO UPDATE SET value = excluded.value`, key, strconv.FormatInt(v, 10))
	return err
}

// CoveredFrom is the earliest time a window may start for Query to
// answer it exactly.
func (s *Store) CoveredFrom() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.covered
}

func (s *Store) setCovered(t time.Time) {
	s.mu.Lock()
	s.covered = t
	s.mu.Unlock()
}

// Record adds one call. It never blocks on the database.
func (s *Store) Record(e Event) {
	if e.Time.IsZero() {
		e.Time = s.now()
	}
	s.mu.Lock()
	s.pending.add(e)
	s.mu.Unlock()
}

func (s *Store) loop() {
	defer close(s.done)
	t := time.NewTicker(flushEvery)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			if err := s.Flush(); err != nil {
				pluginlog.Warnf("stats: flush: %v", err)
			}
		case <-s.stop:
			return
		}
	}
}

// Flush writes every recorded call to the database.
func (s *Store) Flush() error {
	s.mu.Lock()
	b := s.pending
	s.pending = newBatch()
	s.mu.Unlock()
	if !b.empty() {
		if err := s.write(b, nil); err != nil {
			// Put them back for the next flush rather than lose them.
			s.mu.Lock()
			s.pending.merge(b)
			s.mu.Unlock()
			return err
		}
	}
	return s.prune()
}

// write adds a batch of per-minute sums to every resolution of both
// tables in one transaction, then runs then (if any) inside the same
// transaction.
func (s *Store) write(b batch, then func(*sql.Tx) error) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	stmt, err := tx.Prepare(upsert)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for k, u := range b.usage {
		for _, r := range resolutions {
			if _, err := stmt.Exec(r.seconds, floor(k.minute, r.seconds),
				k.Agent, k.User, k.Provider, k.Model,
				u.Requests, u.Errors, u.Cost, u.PromptTokens, u.CompletionTokens, u.TotalTokens,
			); err != nil {
				return err
			}
		}
	}
	runStmt, err := tx.Prepare(upsertRun)
	if err != nil {
		return err
	}
	defer runStmt.Close()
	for k, u := range b.runs {
		for _, r := range resolutions {
			if _, err := runStmt.Exec(r.seconds, floor(k.minute, r.seconds),
				k.run, k.agent, k.user, k.model,
				u.Requests, u.Errors, u.Cost, u.PromptTokens, u.CompletionTokens, u.TotalTokens,
				u.first, u.last,
			); err != nil {
				return err
			}
		}
	}
	if then != nil {
		if err := then(tx); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// prune drops buckets past their resolution's retention.
func (s *Store) prune() error {
	// lastPrune is read under writeMu too: the flush loop and a direct
	// Flush (Close, tests) may prune at once.
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	now := s.now()
	if now.Sub(s.lastPrune) < pruneEvery {
		return nil
	}
	for _, r := range resolutions {
		if r.keep == 0 {
			continue
		}
		for _, table := range []string{"usage", "run_usage"} {
			if _, err := s.db.Exec(`DELETE FROM `+table+` WHERE res = ? AND bucket < ?`,
				r.seconds, now.Add(-r.keep).Unix()); err != nil {
				return err
			}
		}
	}
	s.lastPrune = now
	return nil
}

// Close flushes what is recorded and closes the database.
func (s *Store) Close() error {
	close(s.stop)
	<-s.done
	err := s.Flush()
	return errors.Join(err, s.db.Close())
}

// Field names one of the Dims, to group a Query by.
type Field int

const (
	Agent Field = iota
	User
	Provider
	Model
)

// column is the Field's column in the usage table.
func (f Field) column() string {
	return [...]string{"agent", "user_id", "provider", "model"}[f]
}

// Query is a window to read. Filter's non-empty fields must match
// exactly. Group lists the dims to break the sums down by; the others
// are summed together and come back empty (no Group: one row per
// bucket). Bucket > 0 groups rows into buckets of that size, aligned to
// the unix epoch; it must be a whole number of minutes.
type Query struct {
	Start, End time.Time
	Bucket     time.Duration
	Filter     Dims
	Group      []Field
}

// Row is one (bucket, dims) sum. Bucket is the zero time when the query
// asked for no buckets; a dim not in the query's Group is empty.
type Row struct {
	Bucket time.Time
	Dims
	Usage
}

// ErrNotCovered means the store cannot answer the window exactly; read
// the logs instead.
var ErrNotCovered = errors.New("stats: window not covered")

// Query sums the window, one row per bucket and Dims. It returns
// ErrNotCovered when the window starts before what the store holds.
func (s *Store) Query(ctx context.Context, q Query) ([]Row, error) {
	if q.Start.Before(s.CoveredFrom()) {
		return nil, ErrNotCovered
	}
	bucket := int64(q.Bucket / time.Second)
	if bucket < 0 || (bucket > 0 && bucket%60 != 0) {
		return nil, fmt.Errorf("stats: bucket %s is not a whole number of minutes", q.Bucket)
	}
	segs, ok := plan(q.Start, q.End, s.now(), bucket)
	if !ok {
		return nil, ErrNotCovered
	}
	// SELECT and GROUP BY for the bucket and the grouped dims; a dim
	// not grouped by is selected as ''.
	selectCols, groupBy := "0", ""
	if bucket > 0 {
		selectCols = fmt.Sprintf("(bucket / %d) * %d", bucket, bucket)
		groupBy = " GROUP BY 1"
	}
	grouped := [4]bool{}
	for _, f := range q.Group {
		grouped[f] = true
	}
	for f := Agent; f <= Model; f++ {
		if !grouped[f] {
			selectCols += ", ''"
			continue
		}
		selectCols += ", " + f.column()
		if groupBy == "" {
			groupBy = " GROUP BY " + f.column()
		} else {
			groupBy += ", " + f.column()
		}
	}
	type key struct {
		bucket int64
		Dims
	}
	sums := map[key]*Usage{}
	var order []key
	for _, seg := range segs {
		where := `res = ? AND bucket >= ? AND bucket < ?`
		args := []any{seg.res, seg.from, seg.to}
		for _, f := range []struct{ col, v string }{
			{"agent", q.Filter.Agent}, {"user_id", q.Filter.User},
			{"provider", q.Filter.Provider}, {"model", q.Filter.Model},
		} {
			if f.v != "" {
				where += " AND " + f.col + " = ?"
				args = append(args, f.v)
			}
		}
		rows, err := s.db.QueryContext(ctx, `
			SELECT `+selectCols+`,
				COALESCE(SUM(requests), 0), COALESCE(SUM(errors), 0), COALESCE(SUM(cost), 0),
				COALESCE(SUM(prompt_tokens), 0), COALESCE(SUM(completion_tokens), 0),
				COALESCE(SUM(total_tokens), 0)
			FROM usage WHERE `+where+groupBy, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var k key
			var u Usage
			if err := rows.Scan(&k.bucket, &k.Agent, &k.User, &k.Provider, &k.Model,
				&u.Requests, &u.Errors, &u.Cost, &u.PromptTokens, &u.CompletionTokens, &u.TotalTokens); err != nil {
				rows.Close()
				return nil, err
			}
			if u.Requests == 0 {
				continue // an ungrouped sum over no rows
			}
			if p := sums[k]; p != nil {
				p.add(u)
			} else {
				sums[k] = &u
				order = append(order, k)
			}
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, err
		}
	}
	out := make([]Row, 0, len(order))
	for _, k := range order {
		r := Row{Dims: k.Dims, Usage: *sums[k]}
		if bucket > 0 {
			r.Bucket = time.Unix(k.bucket, 0).UTC()
		}
		out = append(out, r)
	}
	return out, nil
}

// RunQuery is a window of run_usage to read: only Agent's and User's
// calls, when they are set.
type RunQuery struct {
	Start, End time.Time
	Agent      string
	User       string
}

// RunRow is one (run, agent, user, model) sum over a window. Run is
// empty for the calls that carried no run id. First and Last are when
// the earliest and the latest of its calls started.
type RunRow struct {
	Run   string
	Agent string
	User  string
	Model string
	Usage
	First, Last time.Time
}

// Runs sums the window per run, agent, user and model. It returns
// ErrNotCovered when the window starts before what the store holds.
func (s *Store) Runs(ctx context.Context, q RunQuery) ([]RunRow, error) {
	if q.Start.Before(s.CoveredFrom()) {
		return nil, ErrNotCovered
	}
	segs, ok := plan(q.Start, q.End, s.now(), 0)
	if !ok {
		return nil, ErrNotCovered
	}
	sums := map[runKey]*runSums{}
	var order []runKey
	for _, seg := range segs {
		where := `res = ? AND bucket >= ? AND bucket < ?`
		args := []any{seg.res, seg.from, seg.to}
		if q.Agent != "" {
			where += " AND agent = ?"
			args = append(args, q.Agent)
		}
		if q.User != "" {
			where += " AND user_id = ?"
			args = append(args, q.User)
		}
		rows, err := s.db.QueryContext(ctx, `
			SELECT run_id, agent, user_id, model,
				SUM(requests), SUM(errors), SUM(cost),
				SUM(prompt_tokens), SUM(completion_tokens), SUM(total_tokens),
				MIN(first_at), MAX(last_at)
			FROM run_usage WHERE `+where+`
			GROUP BY run_id, agent, user_id, model`, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var k runKey
			var r runSums
			if err := rows.Scan(&k.run, &k.agent, &k.user, &k.model,
				&r.Requests, &r.Errors, &r.Cost, &r.PromptTokens, &r.CompletionTokens, &r.TotalTokens,
				&r.first, &r.last); err != nil {
				rows.Close()
				return nil, err
			}
			if p := sums[k]; p != nil {
				p.add(r)
			} else {
				sums[k] = &r
				order = append(order, k)
			}
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, err
		}
	}
	out := make([]RunRow, 0, len(order))
	for _, k := range order {
		r := sums[k]
		out = append(out, RunRow{
			Run: k.run, Agent: k.agent, User: k.user, Model: k.model,
			Usage: r.Usage,
			First: time.Unix(0, r.first).UTC(),
			Last:  time.Unix(0, r.last).UTC(),
		})
	}
	return out, nil
}
