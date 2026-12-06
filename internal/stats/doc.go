// Package stats keeps usage and cost rollups: per-minute, per-hour and
// per-day buckets of requests, errors, dollars and tokens, broken down
// by (agent, user, provider, model). It is what the dashboard's spend
// and histogram endpoints read, so a 30-day total costs a few thousand
// small rows instead of a walk over every call in Bifrost's logs.db.
//
// Writes: the post-call hooks Record one Event per accounted call
// (internal/hooks), whether or not a macaroon verified. Events are
// summed in memory and flushed to SQLite every flushEvery, each into
// all three resolutions.
//
// Reads: Query answers a [start, end] window, optionally bucketed, from
// the coarsest buckets that fit inside it (days inside, hours at the
// edges, minutes at the very edges; see plan.go). It reports ok=false
// when the store cannot answer the window exactly yet (before the
// backfill reached it, or past a resolution's retention), and the
// caller falls back to reading the logs.
//
// Backfill: on first boot the store has nothing before its own start.
// Backfill walks the existing logs backwards, a day at a time, from
// that start to the oldest log, and records how far it got, so a
// restart resumes and the queryable range grows back from now.
//
// The store is a file the plugin owns (default /app/data/stats.db,
// BIFROST_PLUGIN_STATS_PATH). Bifrost's logs.db is never opened here:
// the backfill reads logs through whatever Source the caller hands it
// (the admin API's /api/logs client).
package stats
