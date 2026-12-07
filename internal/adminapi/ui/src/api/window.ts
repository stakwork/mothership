// Shared helpers: the windows the picker offers, Window label ->
// seconds, and the chart bucket for a window. Kept in /api/ (not
// /pages) because the backend's parseWindow is the authority on this
// set; if it grows a new option, these need to grow with it.

import type { Bucket, Window } from "./manual";

/** The windows the picker offers, and that pages prefetch. */
export const WINDOWS: Window[] = ["1h", "24h", "7d", "30d"];

export function windowToSeconds(w: Window): number {
  switch (w) {
    case "1h":
      return 3600;
    case "6h":
      return 6 * 3600;
    case "24h":
      return 24 * 3600;
    case "7d":
      return 7 * 24 * 3600;
    case "30d":
      return 30 * 24 * 3600;
  }
}

/** The cost chart's bar size for a window: a few dozen bars at most,
 *  in a size the backend's rollups keep (minutes, hours, days). */
export function chartBucket(w: Window): Bucket {
  switch (w) {
    case "1h":
      return "5m";
    case "6h":
      return "10m";
    case "24h":
      return "1h";
    case "7d":
      return "6h";
    case "30d":
      return "1d";
  }
}
