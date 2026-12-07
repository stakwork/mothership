package adminapi

import (
	"context"
	"errors"
	"time"

	"github.com/stakwork/mothership/internal/pluginlog"
	"github.com/stakwork/mothership/internal/stats"
)

// logsSource is stats.Source over Bifrost's /api/logs: what the
// first-boot backfill reads the calls made before the rollups existed
// from. Through the API, never logs.db itself (logstore_client.go,
// "Why an HTTP client").
type logsSource struct{ c *logstoreClient }

func (s logsSource) Oldest(ctx context.Context) (time.Time, bool, error) {
	res, err := s.c.search(ctx, searchOpts{Limit: 1, SortBy: "timestamp", Order: "asc"})
	if err != nil {
		return time.Time{}, false, err
	}
	if len(res.Logs) == 0 {
		return time.Time{}, false, nil
	}
	ts, err := time.Parse(time.RFC3339Nano, res.Logs[0].Timestamp)
	if err != nil {
		return time.Time{}, false, err
	}
	return ts, true, nil
}

// backfillMaxRows bounds one day's read. Far above any real day; it
// only stops a runaway walk.
const backfillMaxRows = 10_000_000

// backfillPageSize and backfillTimeout size the backfill's reads. A log
// row carries the call's messages, so a page is megabytes: on one box a
// 1000-row page was 11 MB and took 2.5 s warm, heavier pages passed the
// dashboard's 5 s cap (logstoreTimeout), and the day restarted every
// 30 s without end. Nobody waits on the backfill, so it reads small
// pages and gives each one a minute.
const (
	backfillPageSize = 200
	backfillTimeout  = time.Minute
)

func (s logsSource) Events(ctx context.Context, from, to, until time.Time) ([]stats.Event, error) {
	logs, err := s.c.searchAll(ctx, searchOpts{StartTime: &from, EndTime: &to}, backfillPageSize, backfillMaxRows)
	if err != nil {
		return nil, err
	}
	out := make([]stats.Event, 0, len(logs))
	for _, l := range logs {
		e, ok := logEvent(l, until)
		if ok {
			out = append(out, e)
		}
	}
	return out, nil
}

// logEvent is a log row as the rollups count it. A row still
// processing, or one that finished at or after until, is left out: the
// hooks recorded that call live.
func logEvent(l logstoreLog, until time.Time) (stats.Event, bool) {
	if l.Status == "processing" {
		return stats.Event{}, false
	}
	ts, err := time.Parse(time.RFC3339Nano, l.Timestamp)
	if err != nil {
		return stats.Event{}, false
	}
	finished := ts.Add(time.Duration(l.Latency * float64(time.Millisecond)))
	if !finished.Before(until) {
		return stats.Event{}, false
	}
	e := stats.Event{
		Time: ts,
		Run:  l.Metadata["run-id"],
		Dims: stats.Dims{
			Agent:    l.Metadata["agent-name"],
			User:     l.Metadata["user-id"],
			Provider: l.Provider,
			Model:    l.Model,
		},
		Usage: stats.Usage{Requests: 1, Cost: l.Cost, TotalTokens: l.tokens()},
	}
	if l.Status == "error" {
		e.Errors = 1
	}
	if t := l.TokenUsage; t != nil {
		e.PromptTokens, e.CompletionTokens = t.PromptTokens, t.CompletionTokens
	}
	return e, true
}

// backfillRetry is how long the backfill waits after a failure: at boot
// the plugin starts before bifrost-http listens.
const backfillRetry = 30 * time.Second

// runStatsBackfill fills the rollups from the logs until it succeeds or
// ctx ends.
func runStatsBackfill(ctx context.Context, c *logstoreClient) {
	if c == nil || stats.Default() == nil {
		return
	}
	src := logsSource{c.withTimeout(backfillTimeout)}
	for {
		err := stats.Backfill(ctx, src)
		if err == nil {
			pluginlog.Logf("stats: backfill complete")
			return
		}
		if errors.Is(err, context.Canceled) {
			return
		}
		pluginlog.Warnf("stats: backfill: %v (retrying in %s)", err, backfillRetry)
		select {
		case <-time.After(backfillRetry):
		case <-ctx.Done():
			return
		}
	}
}
