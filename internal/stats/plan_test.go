package stats

import (
	"sort"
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

func TestPlan_AnswersAtEveryMinuteOfTheDay(t *testing.T) {
	// parseWindow ends a window now, so its start falls at any minute of
	// the day. A start in the last hour before midnight UTC used to fall
	// through to minute buckets, which are gone after 48 h, so 7d and 30d
	// went back to the logs for that hour every day.
	day := time.Date(2026, 12, 6, 0, 0, 17, 0, time.UTC)
	for _, w := range []struct {
		window time.Duration
		bucket int64
	}{
		// The UI's windows with their chart buckets (chartBucket), then
		// the totals.
		{time.Hour, 300}, {24 * time.Hour, 3600}, {7 * 24 * time.Hour, 21600}, {30 * 24 * time.Hour, 86400},
		{time.Hour, 0}, {24 * time.Hour, 0}, {7 * 24 * time.Hour, 0}, {30 * 24 * time.Hour, 0},
	} {
		for m := 0; m < 24*60; m++ {
			now := day.Add(time.Duration(m) * time.Minute)
			start := now.Add(-w.window)
			segs, ok := plan(start, now, now, w.bucket)
			if !ok {
				t.Fatalf("%s window, %ds bucket, ending %s: not ok", w.window, w.bucket, now.Format("15:04:05"))
			}
			// Back to back, each bucket once, from at most an hour
			// before the start through the end.
			sort.Slice(segs, func(i, j int) bool { return segs[i].from < segs[j].from })
			for i := 1; i < len(segs); i++ {
				if segs[i].from != segs[i-1].to {
					t.Fatalf("%s window ending %s: gap or overlap in %v", w.window, now.Format("15:04:05"), segs)
				}
			}
			if from := segs[0].from; from > start.Unix() || from < floor(start.Unix(), 3600) {
				t.Fatalf("%s window ending %s: starts at %s", w.window, now.Format("15:04:05"), time.Unix(from, 0).UTC())
			}
			if to := segs[len(segs)-1].to; to != now.Unix()+1 {
				t.Fatalf("%s window ending %s: ends at %s", w.window, now.Format("15:04:05"), time.Unix(to, 0).UTC())
			}
		}
	}
}
