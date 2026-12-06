package stats

import (
	"testing"
	"time"
)

// covers reports whether segs read exactly the buckets of [lo, hi) at
// minute granularity: every minute in the range once, none outside.
func coverage(segs []segment) map[int64]int {
	seen := map[int64]int{}
	for _, s := range segs {
		for b := s.from; b < s.to; b += s.res {
			for m := b; m < b+s.res; m += 60 {
				seen[m]++
			}
		}
	}
	return seen
}

func TestPlan_TilesWindowWithoutOverlap(t *testing.T) {
	now := time.Date(2026, 12, 6, 15, 37, 20, 0, time.UTC)
	for _, window := range []time.Duration{
		10 * time.Minute, time.Hour, 24 * time.Hour, 36 * time.Hour,
	} {
		start := now.Add(-window)
		segs, ok := plan(start, now, now, 0)
		if !ok {
			t.Fatalf("%s: not ok", window)
		}
		seen := coverage(segs)
		lo, hi := floor(start.Unix(), 60), floor(now.Unix(), 60)
		for m := lo; m <= hi; m += 60 {
			if seen[m] != 1 {
				t.Fatalf("%s: minute %s read %d times", window, time.Unix(m, 0).UTC(), seen[m])
			}
		}
		if len(seen) != int((hi-lo)/60+1) {
			t.Fatalf("%s: read %d minutes, want %d", window, len(seen), (hi-lo)/60+1)
		}
	}
}

func TestPlan_UsesCoarseBucketsInside(t *testing.T) {
	now := time.Date(2026, 12, 6, 15, 37, 20, 0, time.UTC)
	segs, ok := plan(now.Add(-30*24*time.Hour), now, now, 0)
	if !ok {
		t.Fatal("not ok")
	}
	var days int64
	for _, s := range segs {
		if s.res == 86400 {
			days += (s.to - s.from) / 86400
		}
	}
	if days < 28 {
		t.Fatalf("a 30-day window should read whole days from day buckets, got %d days in %v", days, segs)
	}
	if len(segs) > 8 {
		t.Fatalf("too many segments: %v", segs)
	}
}

func TestPlan_OldEdgeWidensToTheHour(t *testing.T) {
	// 30 days ago the minute buckets are gone: the left edge comes from
	// the hour bucket around it, so it is read whole (once), never lost.
	now := time.Date(2026, 12, 6, 15, 37, 20, 0, time.UTC)
	start := now.Add(-30 * 24 * time.Hour)
	segs, ok := plan(start, now, now, 0)
	if !ok {
		t.Fatal("not ok")
	}
	seen := coverage(segs)
	for m := floor(start.Unix(), 3600); m <= floor(now.Unix(), 60); m += 60 {
		if seen[m] != 1 {
			t.Fatalf("minute %s read %d times", time.Unix(m, 0).UTC(), seen[m])
		}
	}
	for m, n := range seen {
		if m < floor(start.Unix(), 3600) || n != 1 {
			t.Fatalf("minute %s read %d times", time.Unix(m, 0).UTC(), n)
		}
	}
}

func TestPlan_ChartBucketLimitsResolutions(t *testing.T) {
	now := time.Date(2026, 12, 6, 15, 37, 20, 0, time.UTC)
	segs, ok := plan(now.Add(-7*24*time.Hour), now, now, 3600)
	if !ok {
		t.Fatal("not ok")
	}
	for _, s := range segs {
		if s.res > 3600 {
			t.Fatalf("1h chart bucket must not read %ds buckets: %v", s.res, segs)
		}
	}
	// 5-minute buckets over a week: only minutes divide 300 and they
	// are kept for two days.
	if _, ok := plan(now.Add(-7*24*time.Hour), now, now, 300); ok {
		t.Fatal("5m buckets over 7 days must not be answerable")
	}
	if _, ok := plan(now.Add(-24*time.Hour), now, now, 300); !ok {
		t.Fatal("5m buckets over 24h must be answerable")
	}
}
