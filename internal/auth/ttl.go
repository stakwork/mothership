package auth

import (
	"time"
)

// maxKeyTTL is the longest anything about a token is kept.
const maxKeyTTL = 10 * 365 * 24 * time.Hour

// runKeyTTL is how long Redis keeps what it knows about a token that
// ends at exp: a run's counters (cost:run, steps:run, meta:run) and a
// revoked nonce. That must be as long as the token can be used, or a
// spent cap starts over and a revoked token works again. So it is the
// time left plus an hour, and at least an hour:
//
//   - The hour after ensures a PostHook firing right at exp doesn't
//     race TTL eviction with the next reader.
//   - The hour's floor handles tokens already near or past expiry when
//     the call lands.
//
// Phase 6 also capped it at 7 days, to bound Redis's memory. A
// delegation lasts 60. What bounds it now is block 0's exp, which only
// the org can sign (see accumulate). maxKeyTTL is there for an exp so
// far off that the sum would overflow.
func runKeyTTL(exp, now time.Time) time.Duration {
	const grace = 1 * time.Hour
	return min(max(exp.Sub(now), 0), maxKeyTTL-grace) + grace
}

// parseRFC3339 is a tiny convenience that returns the zero time on
// parse error rather than (time.Time{}, error). Phase-4 timestamps
// are validated at JSON-unmarshal time by the pure verifier; if we
// get here with a non-RFC3339 string something has gone wrong
// upstream and the safest behavior for TTL math is "treat as
// already-expired" — which the floor handles.
func parseRFC3339(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}
	}
	return t
}
