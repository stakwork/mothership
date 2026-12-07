package adminapi

import (
	"net/http"
	"sort"
	"time"
)

// ─── /_plugin/agents/:name/runs ──────────────────────────────────────
//
// The agent's runs in the window, one row per run-id, most recent
// activity first. Backs the "Recent runs" table on the AgentDetail
// page. Before this endpoint the page derived that table from
// `/histogram/cost?dimension=run-id`, which is not agent-scoped and
// orders by spend — so an operator selecting canvas-agent saw every
// agent's runs, ranked by cost, with the run they had just fired
// nowhere near the top.
//
// Read from the rollups' run_usage (one row per run, agent, user and
// model per bucket) once they hold the window, else by paging the
// window out of Bifrost's /api/logs filtered by `metadata.agent-name`
// (usage.go, runs). Either way the rows are grouped by run id in Go.
// Calls without a run id are dropped (a bare call outside any run has
// nothing to link to).

// AgentRunSummary is one row of /_plugin/agents/:name/runs.
type AgentRunSummary struct {
	RunID string `json:"run_id"`
	// UserID is `metadata.user-id` from the run's first row that
	// carries one — the same key the People pages are keyed on, so
	// the dashboard can link straight to /people/:id. Empty when
	// no row was stamped.
	UserID string `json:"user_id,omitempty"`
	// Models the run called, most-used first (ties by name). A run
	// usually has one; a "+N" affordance in the UI covers the rest.
	Models       []string `json:"models"`
	TotalCost    float64  `json:"total_cost"`
	TotalTokens  int64    `json:"total_tokens"`
	RequestCount int64    `json:"request_count"`
	FirstSeen    string   `json:"first_seen,omitempty"`
	LastSeen     string   `json:"last_seen,omitempty"`
}

// AgentRunsResponse is the envelope for /_plugin/agents/:name/runs.
// `total` is the run count in the window before ?limit=/?offset=
// paging, so the UI can say "showing 50 of 120".
type AgentRunsResponse struct {
	AgentName string            `json:"agent_name"`
	Window    string            `json:"window"`
	Total     int               `json:"total"`
	Runs      []AgentRunSummary `json:"runs"`
}

func (h *observabilityHandlers) agentRuns(w http.ResponseWriter, r *http.Request, name string) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	window, start, end, ok := parseWindow(w, r)
	if !ok {
		return
	}
	limit, offset, ok := parsePagination(w, r)
	if !ok {
		return
	}
	rows, err := h.runs(r.Context(), start, end, map[string]string{"agent-name": name})
	if err != nil {
		writeUpstreamError(w, err, "agents.runs")
		return
	}

	runs := summarizeRuns(rows)
	total := len(runs)
	if offset > len(runs) {
		offset = len(runs)
	}
	runs = runs[offset:]
	if len(runs) > limit {
		runs = runs[:limit]
	}
	writeJSON(w, http.StatusOK, AgentRunsResponse{
		AgentName: name,
		Window:    window,
		Total:     total,
		Runs:      runs,
	})
}

// summarizeRuns groups rows by run id and returns one summary per run,
// sorted by last activity, newest first (ties by run-id so the order is
// stable across polls). Rows with no run id are skipped. The run's
// user is read off its earliest row that carries one — a fixed rule
// rather than "first row scanned", because the row order is Bifrost's
// (newest first) or the rollups', and, through the window cache, a
// splice of a fresh tail over older rows.
func summarizeRuns(rows []runRow) []AgentRunSummary {
	type agg struct {
		user        string
		userAt      time.Time
		models      map[string]int64
		cost        float64
		tokens      int64
		count       int64
		first, last time.Time
	}
	byRun := map[string]*agg{}
	for _, u := range rows {
		if u.run == "" {
			continue
		}
		a, ok := byRun[u.run]
		if !ok {
			a = &agg{models: map[string]int64{}}
			byRun[u.run] = a
		}
		if u.model != "" {
			a.models[u.model] += u.requests
		}
		a.cost += u.cost
		a.tokens += u.tokens
		a.count += u.requests
		if u.user != "" && (a.user == "" || u.first.Before(a.userAt)) {
			a.user, a.userAt = u.user, u.first
		}
		a.first = earliest(a.first, u.first)
		a.last = latest(a.last, u.last)
	}

	out := make([]AgentRunSummary, 0, len(byRun))
	for id, a := range byRun {
		models := make([]string, 0, len(a.models))
		for m := range a.models {
			models = append(models, m)
		}
		sort.Slice(models, func(i, j int) bool {
			if a.models[models[i]] != a.models[models[j]] {
				return a.models[models[i]] > a.models[models[j]]
			}
			return models[i] < models[j]
		})
		out = append(out, AgentRunSummary{
			RunID:        id,
			UserID:       a.user,
			Models:       models,
			TotalCost:    a.cost,
			TotalTokens:  a.tokens,
			RequestCount: a.count,
			FirstSeen:    seenAt(a.first),
			LastSeen:     seenAt(a.last),
		})
	}
	sortByLastSeen(out, func(r AgentRunSummary) (string, string) { return r.LastSeen, r.RunID })
	return out
}

// sortByLastSeen orders rows newest activity first, ties by id. Compare
// as times, not strings: RFC3339Nano trims trailing zeros, so "…:00Z"
// sorts after "…:00.5Z" lexicographically.
func sortByLastSeen[T any](rows []T, key func(T) (lastSeen, id string)) {
	sort.Slice(rows, func(i, j int) bool {
		si, idi := key(rows[i])
		sj, idj := key(rows[j])
		ti, tj := parseLogTimestamp(si), parseLogTimestamp(sj)
		if !ti.Equal(tj) {
			return ti.After(tj)
		}
		return idi < idj
	})
}

// parseLogTimestamp reads a Bifrost row timestamp. Unparseable
// values sort as the zero time — oldest — rather than being dropped,
// so a malformed row still counts toward the run's totals.
func parseLogTimestamp(s string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}
	}
	return t
}
