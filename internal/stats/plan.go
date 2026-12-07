package stats

import "time"

// resolution is one bucket size the store keeps, and for how long.
// keep == 0 keeps it forever.
type resolution struct {
	seconds int64
	keep    time.Duration
}

// resolutions, coarsest first. Hours are kept past the longest window
// the API accepts (366 days, parseWindow), so any window's edges can be
// served from hours; minutes cover the last two days for fine edges and
// short-bucket charts.
var resolutions = []resolution{
	{seconds: 86400},
	{seconds: 3600, keep: 400 * 24 * time.Hour},
	{seconds: 60, keep: 48 * time.Hour},
}

// segment is one range read from one resolution: buckets in [from, to),
// unix seconds.
type segment struct {
	res      int64
	from, to int64
}

// plan splits [start, end] into segments: each resolution serves the
// part of the window it tiles exactly, and the edges left over go to
// the next finer resolution. An edge no finer resolution still keeps
// is taken from the bucket around it, so the window is widened by less
// than one such bucket (at most an hour inside retention). The finest
// resolution allowed serves whatever is left, its first bucket
// included.
//
// maxRes, when > 0, allows only resolutions that divide it (a chart's
// bucket size), so every row falls wholly inside one chart bucket. ok is
// false when no allowed resolution keeps the start of the window.
func plan(start, end, now time.Time, maxRes int64) (segs []segment, ok bool) {
	var tiers []resolution
	for _, r := range resolutions {
		if maxRes <= 0 || (r.seconds <= maxRes && maxRes%r.seconds == 0) {
			tiers = append(tiers, r)
		}
	}
	if len(tiers) == 0 || !end.After(start) {
		return nil, len(tiers) > 0
	}
	keeps := func(r resolution, t int64) bool {
		return r.keep == 0 || t >= now.Add(-r.keep).Unix()
	}
	ok = true
	var walk func(lo, hi int64, i int)
	walk = func(lo, hi int64, i int) {
		if lo >= hi {
			return
		}
		r := tiers[i]
		if i == len(tiers)-1 {
			from := floor(lo, r.seconds)
			if !keeps(r, from) {
				ok = false
			}
			segs = append(segs, segment{r.seconds, from, hi})
			return
		}
		a, b := ceil(lo, r.seconds), floor(hi, r.seconds)
		if a >= b {
			// The tail of one bucket (a coarser segment's left edge,
			// shorter than this resolution) that finer buckets no
			// longer keep: take this bucket whole, as below.
			if a == hi && keeps(r, floor(lo, r.seconds)) && !keeps(tiers[i+1], floor(lo, tiers[i+1].seconds)) {
				segs = append(segs, segment{r.seconds, floor(lo, r.seconds), hi})
				return
			}
			walk(lo, hi, i+1)
			return
		}
		if !keeps(r, a) {
			// Too old for this resolution: let the finer ones try,
			// which fail the same way.
			walk(lo, hi, i+1)
			return
		}
		segs = append(segs, segment{r.seconds, a, b})
		// Left edge: finer buckets when they still exist, else this
		// resolution's bucket around it.
		if lo < a {
			if keeps(tiers[i+1], floor(lo, tiers[i+1].seconds)) {
				walk(lo, a, i+1)
			} else {
				segs = append(segs, segment{r.seconds, floor(lo, r.seconds), a})
			}
		}
		walk(b, hi, i+1)
	}
	walk(start.Unix(), end.Unix()+1, 0)
	return segs, ok
}

func floor(t, step int64) int64 { return t - mod(t, step) }

func ceil(t, step int64) int64 {
	if m := mod(t, step); m != 0 {
		return t - m + step
	}
	return t
}

func mod(t, step int64) int64 {
	m := t % step
	if m < 0 {
		m += step
	}
	return m
}
