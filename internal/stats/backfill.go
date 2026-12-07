package stats

import (
	"context"
	"database/sql"
	"time"

	"github.com/stakwork/mothership/internal/pluginlog"
)

// Source is where Backfill reads the calls made before the store began
// recording.
type Source interface {
	// Oldest is the start time of the oldest call there is; ok is
	// false when there are none.
	Oldest(ctx context.Context) (t time.Time, ok bool, err error)
	// Events returns the calls that started in [from, to) and finished
	// before until. A call that finished at or after until was recorded
	// live, so leaving it out keeps it from being counted twice.
	Events(ctx context.Context, from, to, until time.Time) ([]Event, error)
}

// backfillChunk is how much history one Backfill step reads and writes.
const backfillChunk = 24 * time.Hour

// Backfill fills the store with the calls src holds from before it
// began recording, newest first, a day at a time. Each day is written
// with the progress marker in one transaction, so a restart resumes
// where it stopped, and CoveredFrom moves back with it. Returns at once
// when an earlier run finished.
func (s *Store) Backfill(ctx context.Context, src Source) error {
	m, err := s.meta()
	if err != nil {
		return err
	}
	if _, done := m[metaComplete]; done {
		return nil
	}
	cursor := s.started
	if c, ok := m[metaCursor]; ok {
		cursor = time.Unix(c, 0)
	}
	oldest, has, err := src.Oldest(ctx)
	if err != nil {
		return err
	}
	for has && cursor.After(oldest) {
		from := cursor.Add(-backfillChunk)
		if from.Before(oldest) {
			from = oldest
		}
		events, err := src.Events(ctx, from, cursor, s.started)
		if err != nil {
			return err
		}
		b := newBatch()
		n := 0
		for _, e := range events {
			if e.Time.Before(from) || !e.Time.Before(cursor) {
				continue
			}
			b.add(e)
			n++
		}
		next := from
		if err := s.write(b, func(tx *sql.Tx) error {
			return s.setMeta(tx, metaCursor, next.Unix())
		}); err != nil {
			return err
		}
		pluginlog.Logf("stats: backfilled %s .. %s: %d calls", from.UTC().Format(time.RFC3339), cursor.UTC().Format(time.RFC3339), n)
		cursor = next
		s.setCovered(time.Unix(ceil(cursor.Unix(), 60), 0))
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	// Nothing older: the store answers any window from here on.
	if err := s.setMeta(nil, metaComplete, 0); err != nil {
		return err
	}
	s.setCovered(time.Time{})
	return nil
}
