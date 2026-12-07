package adminapi

import (
	"context"
	"errors"
	"time"

	"github.com/stakwork/mothership/internal/stats"
)

// The spend and histogram endpoints read usage through usageReader:
// from the rollups (internal/stats) when they can answer the window,
// otherwise from Bifrost's logs the way every rollup used to (the
// window cache, logwindow.go). Either way a handler sees usageRows and
// sums them, so the two paths cannot disagree about what a total means.
//
// The rollups answer when:
//   - the store is open (stats.Init succeeded) and holds the window
//     (the first-boot backfill has reached its start);
//   - the filter and the dimensions the handler reads are ones the
//     rollups keep: agent-name and user-id (provider and model ride on
//     every row). run-id and session-id are per-call and stay on the
//     logs.

// usageRow is a slice of calls: one log row, or one rollup bucket.
type usageRow struct {
	// ts is the call's start (a log row) or the bucket's start (a
	// rollup row asked for in buckets). Zero when the log row's
	// timestamp did not parse, or for an unbucketed rollup row.
	ts       time.Time
	agent    string
	user     string
	provider string
	model    string
	// meta is the log row's full metadata, for dimensions the rollups
	// do not keep. nil on rollup rows.
	meta map[string]string

	requests   int64
	cost       float64
	tokens     int64 // total: prompt + completion when the provider left it 0
	prompt     int64
	completion int64
}

// dim returns the row's value for a dashboard dimension.
func (u usageRow) dim(name string) string {
	switch name {
	case "agent-name":
		return u.agent
	case "user-id":
		return u.user
	case "provider":
		return u.provider
	case "model":
		return u.model
	}
	return u.meta[name]
}

// rollupDims maps the dimensions the rollups keep to their field.
// agent-name and user-id are also the filters they answer.
var rollupDims = map[string]stats.Field{
	"agent-name": stats.Agent,
	"user-id":    stats.User,
	"provider":   stats.Provider,
	"model":      stats.Model,
}

type usageReader struct {
	logs  *logstoreClient
	stats func() *stats.Store // nil, or returning nil ⇒ logs only
}

// usageQuery is one read: a window, an optional chart bucket, the
// metadata filters (metadataFilterFromQuery's shape), and the
// dimensions the caller will read (usageRow.dim, or the field). Rows
// from the rollups carry only those; the rest of each row is summed
// over.
type usageQuery struct {
	start, end time.Time
	bucket     time.Duration
	filter     map[string]string
	dims       []string
}

func (r usageReader) usage(ctx context.Context, q usageQuery) ([]usageRow, error) {
	if rows, ok, err := r.fromRollups(ctx, q); ok || err != nil {
		return rows, err
	}
	logs, err := r.logs.windowLogs(ctx, searchOpts{
		StartTime: &q.start,
		EndTime:   &q.end,
		Metadata:  q.filter,
	})
	if err != nil {
		return nil, err
	}
	rows := make([]usageRow, 0, len(logs))
	for _, l := range logs {
		ts, _ := time.Parse(time.RFC3339Nano, l.Timestamp)
		row := usageRow{
			ts:       ts,
			agent:    l.Metadata["agent-name"],
			user:     l.Metadata["user-id"],
			provider: l.Provider,
			model:    l.Model,
			meta:     l.Metadata,
			requests: 1,
			cost:     l.Cost,
			tokens:   l.tokens(),
		}
		if t := l.TokenUsage; t != nil {
			row.prompt, row.completion = t.PromptTokens, t.CompletionTokens
		}
		rows = append(rows, row)
	}
	return rows, nil
}

// fromRollups answers q from the rollups; ok is false when they cannot
// (see the file comment) and the caller should read the logs.
func (r usageReader) fromRollups(ctx context.Context, q usageQuery) (rows []usageRow, ok bool, err error) {
	if r.stats == nil {
		return nil, false, nil
	}
	s := r.stats()
	if s == nil {
		return nil, false, nil
	}
	var filter stats.Dims
	for k, v := range q.filter {
		switch k {
		case "agent-name":
			filter.Agent = v
		case "user-id":
			filter.User = v
		default:
			return nil, false, nil
		}
	}
	if q.bucket%time.Minute != 0 {
		return nil, false, nil
	}
	var group []stats.Field
	for _, d := range q.dims {
		f, ok := rollupDims[d]
		if !ok {
			return nil, false, nil
		}
		group = append(group, f)
	}
	got, err := s.Query(ctx, stats.Query{Start: q.start, End: q.end, Bucket: q.bucket, Filter: filter, Group: group})
	if errors.Is(err, stats.ErrNotCovered) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	rows = make([]usageRow, 0, len(got))
	for _, g := range got {
		rows = append(rows, usageRow{
			ts:         g.Bucket,
			agent:      g.Agent,
			user:       g.User,
			provider:   g.Provider,
			model:      g.Model,
			requests:   g.Requests,
			cost:       g.Cost,
			tokens:     g.TotalTokens,
			prompt:     g.PromptTokens,
			completion: g.CompletionTokens,
		})
	}
	return rows, true, nil
}

// usageTotals sums rows.
type usageTotals struct {
	cost     float64
	tokens   int64
	requests int64
}

func (t *usageTotals) add(u usageRow) {
	t.cost += u.cost
	t.tokens += u.tokens
	t.requests += u.requests
}

// rollupTotals sums a window from the rollups alone; ok is false when
// they cannot answer it and the caller should ask the logs.
func (h *observabilityHandlers) rollupTotals(ctx context.Context, start, end time.Time, filter map[string]string) (t usageTotals, ok bool, err error) {
	rows, ok, err := usageReader{stats: h.stats}.fromRollups(ctx, usageQuery{start: start, end: end, filter: filter})
	for _, u := range rows {
		t.add(u)
	}
	return t, ok, err
}

// runRow is a slice of calls for the pages that list runs: one log
// row, or one run_usage row (one run, agent, user and model). run is
// empty for calls with no run id. first and last are when the earliest
// and the latest of its calls started; zero when a log row's timestamp
// did not parse.
type runRow struct {
	run, agent, user, model string

	requests    int64
	cost        float64
	tokens      int64
	first, last time.Time
}

// runs reads the rows the agent-runs and user pages sum: from the
// rollups' run_usage when they hold the window and the filter is one
// they answer (agent-name, user-id), otherwise from the logs. Either
// way the handler sees runRows, so the two paths cannot disagree.
func (r usageReader) runs(ctx context.Context, start, end time.Time, filter map[string]string) ([]runRow, error) {
	if rows, ok, err := r.runsFromRollups(ctx, start, end, filter); ok || err != nil {
		return rows, err
	}
	logs, err := r.logs.windowLogs(ctx, searchOpts{
		StartTime: &start,
		EndTime:   &end,
		Metadata:  filter,
	})
	if err != nil {
		return nil, err
	}
	rows := make([]runRow, 0, len(logs))
	for _, l := range logs {
		ts := parseLogTimestamp(l.Timestamp)
		rows = append(rows, runRow{
			run:      l.Metadata["run-id"],
			agent:    l.Metadata["agent-name"],
			user:     l.Metadata["user-id"],
			model:    l.Model,
			requests: 1,
			cost:     l.Cost,
			tokens:   l.tokens(),
			first:    ts,
			last:     ts,
		})
	}
	return rows, nil
}

func (r usageReader) runsFromRollups(ctx context.Context, start, end time.Time, filter map[string]string) (rows []runRow, ok bool, err error) {
	if r.stats == nil {
		return nil, false, nil
	}
	s := r.stats()
	if s == nil {
		return nil, false, nil
	}
	q := stats.RunQuery{Start: start, End: end}
	for k, v := range filter {
		switch k {
		case "agent-name":
			q.Agent = v
		case "user-id":
			q.User = v
		default:
			return nil, false, nil
		}
	}
	got, err := s.Runs(ctx, q)
	if errors.Is(err, stats.ErrNotCovered) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	rows = make([]runRow, 0, len(got))
	for _, g := range got {
		rows = append(rows, runRow{
			run:      g.Run,
			agent:    g.Agent,
			user:     g.User,
			model:    g.Model,
			requests: g.Requests,
			cost:     g.Cost,
			tokens:   g.TotalTokens,
			first:    g.First,
			last:     g.Last,
		})
	}
	return rows, true, nil
}

// earliest and latest keep the zero time (a timestamp that did not
// parse) out of a first or last seen.
func earliest(a, b time.Time) time.Time {
	if a.IsZero() || (!b.IsZero() && b.Before(a)) {
		return b
	}
	return a
}

func latest(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// seenAt is a first or last seen on the wire: RFC 3339 in UTC, empty
// when unknown.
func seenAt(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}
