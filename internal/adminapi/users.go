package adminapi

import (
	"errors"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/stakwork/mothership/internal/auth"
	"github.com/stakwork/mothership/internal/pluginlog"
)

// UserAgentUsage is one row in `UserDetailResponse.AgentsUsed` —
// a per-agent rollup scoped to this user's traffic in the window.
type UserAgentUsage struct {
	AgentName    string  `json:"agent_name"`
	TotalCost    float64 `json:"total_cost"`
	RequestCount int64   `json:"request_count"`
	LastSeen     string  `json:"last_seen,omitempty"`
}

// UserRunSummary is one row in `UserDetailResponse.RecentRuns`.
// Phase 8 keeps this lightweight — the dashboard renders cost +
// agent + first/last-seen and links into RunDetail for the full
// call log.
type UserRunSummary struct {
	RunID        string  `json:"run_id"`
	AgentName    string  `json:"agent_name"`
	TotalCost    float64 `json:"total_cost"`
	RequestCount int64   `json:"request_count"`
	FirstSeen    string  `json:"first_seen,omitempty"`
	LastSeen     string  `json:"last_seen,omitempty"`
}

// UserDetailResponse is the wire shape for /_plugin/users/:id.
//
// Composition
// -----------
// Everything is derived from one read of the user's calls in the
// window: the rollups' run_usage once they hold it, else a paged scan
// of Bifrost's logs filtered by `metadata.user-id = <id>` (usage.go,
// runs). One in-memory aggregation pass; the dashboard renders the
// result without further fan-out.
type UserDetailResponse struct {
	UserID       string           `json:"user_id"`
	Window       string           `json:"window"`
	TotalCost    float64          `json:"total_cost"`
	RequestCount int64            `json:"request_count"`
	AgentsUsed   []UserAgentUsage `json:"agents_used"`
	RecentRuns   []UserRunSummary `json:"recent_runs"`
	FirstSeen    string           `json:"first_seen,omitempty"`
	LastSeen     string           `json:"last_seen,omitempty"`
}

// UserSpendResponse is the envelope for /_plugin/users/:id/spend —
// the user's totals over the window, straight from Bifrost's
// SearchStats (one limit=1 call, no row paging).
type UserSpendResponse struct {
	UserID       string  `json:"user_id"`
	Window       string  `json:"window"`
	TotalCost    float64 `json:"total_cost"`
	TotalTokens  int64   `json:"total_tokens"`
	RequestCount int64   `json:"request_count"`
}

// UserQuotaResponse is the envelope for /_plugin/users/:id/quota:
// the user's Bifrost Customer budget (Hive's reconciler provisions
// one per workspace × user; llm-governance-v2.md "Hive as credential
// broker") blended with the runs the accumulator has indexed for
// them in Redis.
//
// Two independent degradations, both non-fatal:
//   - no Customer for this id ⇒ customer_found=false, budget fields
//     null (pre-reconciler traffic, or an id that was only ever a
//     dim value).
//   - Redis unavailable ⇒ redis_available=false, inflight_runs null.
//
// The budget window is whatever Bifrost's reset_duration says
// (Bifrost duration vocabulary); phase 7's sketch called it
// "daily", but the reconciler decides that, not the plugin.
type UserQuotaResponse struct {
	UserID        string   `json:"user_id"`
	CustomerFound bool     `json:"customer_found"`
	BudgetUSD     *float64 `json:"budget_usd"`
	BudgetWindow  string   `json:"budget_window,omitempty"`
	SpentUSD      float64  `json:"spent_usd"`
	RemainingUSD  *float64 `json:"remaining_usd"`
	// BudgetLastReset is Bifrost's last_reset (RFC3339); the next
	// reset is last_reset + budget_window.
	BudgetLastReset string        `json:"budget_last_reset,omitempty"`
	RedisAvailable  bool          `json:"redis_available"`
	InflightRuns    []InflightRun `json:"inflight_runs"`
}

// InflightRun is one run in a user's quota view: the live
// accumulators and caps from Redis, as /runs/:id/state would report
// them. "In flight" means the macaroon layer hasn't expired; a run
// that finished early still lists until its exp passes.
type InflightRun struct {
	RunID      string   `json:"run_id"`
	AgentName  string   `json:"agent_name,omitempty"`
	CostUSD    float64  `json:"cost_usd"`
	Steps      int64    `json:"steps"`
	MaxCostUSD *float64 `json:"max_cost_usd"`
	MaxSteps   *int64   `json:"max_steps"`
	Exp        string   `json:"exp,omitempty"`
	Killed     bool     `json:"killed"`
}

// maxInflightRuns caps the quota view's run list. The index is
// pruned by exp on read, so this only matters for a user driving an
// unusual number of concurrent runs.
const maxInflightRuns = 50

// userDetail dispatches the /_plugin/users/ subtree:
//
//	/_plugin/users/{user_id}         → the phase-8 rollup below
//	/_plugin/users/{user_id}/spend   → userSpend
//	/_plugin/users/{user_id}/quota   → userQuota
//
// Anything else 404s.
func (h *observabilityHandlers) userDetail(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	const prefix = "/_plugin/users/"
	rest := strings.TrimPrefix(r.URL.Path, prefix)
	parts := strings.Split(rest, "/")
	switch {
	case len(parts) == 1 && parts[0] != "":
		h.userRollup(w, r, parts[0])
	case len(parts) == 2 && parts[0] != "" && parts[1] == "spend":
		h.userSpend(w, r, parts[0])
	case len(parts) == 2 && parts[0] != "" && parts[1] == "quota":
		h.userQuota(w, r, parts[0])
	default:
		http.NotFound(w, r)
	}
}

// userSpend handles `GET /_plugin/users/:user_id/spend`. Filters on
// metadata.user-id, not Bifrost's customer_id column — see the
// source-of-truth note on spendByUser. Read from the usage rollups when
// they hold the window (usage.go), else from Bifrost's search stats.
func (h *observabilityHandlers) userSpend(w http.ResponseWriter, r *http.Request, userID string) {
	window, start, end, ok := parseWindow(w, r)
	if !ok {
		return
	}
	filter := map[string]string{"user-id": userID}
	if t, ok, err := h.rollupTotals(r.Context(), start, end, filter); err != nil {
		writeUpstreamError(w, err, "users.spend")
		return
	} else if ok {
		writeJSON(w, http.StatusOK, UserSpendResponse{
			UserID:       userID,
			Window:       window,
			TotalCost:    t.cost,
			TotalTokens:  t.tokens,
			RequestCount: t.requests,
		})
		return
	}
	res, err := h.logs.search(r.Context(), searchOpts{
		StartTime: &start,
		EndTime:   &end,
		Metadata:  filter,
		Limit:     1,
	})
	if err != nil {
		writeUpstreamError(w, err, "users.spend")
		return
	}
	writeJSON(w, http.StatusOK, UserSpendResponse{
		UserID:       userID,
		Window:       window,
		TotalCost:    res.Stats.TotalCost,
		TotalTokens:  res.Stats.TotalTokens,
		RequestCount: res.Stats.TotalRequests,
	})
}

// userQuota handles `GET /_plugin/users/:user_id/quota`.
func (h *observabilityHandlers) userQuota(w http.ResponseWriter, r *http.Request, userID string) {
	cust, err := h.logs.customer(r.Context(), userID)
	if err != nil {
		writeUpstreamError(w, err, "users.quota")
		return
	}
	out := UserQuotaResponse{UserID: userID}
	if cust != nil {
		out.CustomerFound = true
		// Hive provisions one budget per customer; if there are
		// several, the first is the one the reconciler wrote.
		if len(cust.Budgets) > 0 {
			b := cust.Budgets[0]
			cap := b.MaxLimit
			remaining := b.MaxLimit - b.CurrentUsage
			if remaining < 0 {
				remaining = 0
			}
			out.BudgetUSD = &cap
			out.BudgetWindow = b.ResetDuration
			out.SpentUSD = b.CurrentUsage
			out.RemainingUSD = &remaining
			out.BudgetLastReset = b.LastReset
		}
	}

	// Live portion. Any Redis failure degrades to "unavailable"
	// rather than failing the budget half — the spec's contract for
	// this endpoint is "return the logs-derived portion".
	now := time.Now().UTC()
	ids, err := auth.ListUserRuns(r.Context(), userID, now, maxInflightRuns)
	if err != nil {
		if !errors.Is(err, auth.ErrRedisUnavailable) {
			pluginlog.Warnf("adminapi: users.quota: run index for %s: %v", userID, err)
		}
		writeJSON(w, http.StatusOK, out)
		return
	}
	out.RedisAvailable = true
	out.InflightRuns = make([]InflightRun, 0, len(ids))
	for _, id := range ids {
		st, err := auth.GetRunState(r.Context(), id)
		if err != nil {
			pluginlog.Warnf("adminapi: users.quota: run state %s: %v", id, err)
			continue
		}
		out.InflightRuns = append(out.InflightRuns, InflightRun{
			RunID:      st.RunID,
			AgentName:  st.AgentName,
			CostUSD:    st.CostUSD,
			Steps:      st.Steps,
			MaxCostUSD: capUSD(st),
			MaxSteps:   capSteps(st),
			Exp:        st.Exp,
			Killed:     st.Killed,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

// userRollup is the phase-8 `GET /_plugin/users/:user_id` body.
func (h *observabilityHandlers) userRollup(w http.ResponseWriter, r *http.Request, userID string) {
	window, start, end, ok := parseWindow(w, r)
	if !ok {
		return
	}

	rows, err := h.runs(r.Context(), start, end, map[string]string{"user-id": userID})
	if err != nil {
		writeUpstreamError(w, err, "users.detail")
		return
	}

	out := UserDetailResponse{
		UserID:     userID,
		Window:     window,
		AgentsUsed: []UserAgentUsage{},
		RecentRuns: []UserRunSummary{},
	}

	// Per-agent and per-run aggregation in one pass. A run's agent is
	// read off its earliest row that carries one (summarizeRuns' rule
	// for the user).
	type agentAgg struct {
		cost  float64
		count int64
		last  time.Time
	}
	type runAgg struct {
		agent       string
		agentAt     time.Time
		cost        float64
		count       int64
		first, last time.Time
	}
	byAgent := map[string]*agentAgg{}
	byRun := map[string]*runAgg{}

	var first, last time.Time
	for _, u := range rows {
		out.TotalCost += u.cost
		out.RequestCount += u.requests
		first = earliest(first, u.first)
		last = latest(last, u.last)

		if u.agent != "" {
			a, ok := byAgent[u.agent]
			if !ok {
				a = &agentAgg{}
				byAgent[u.agent] = a
			}
			a.cost += u.cost
			a.count += u.requests
			a.last = latest(a.last, u.last)
		}

		if u.run != "" {
			ru, ok := byRun[u.run]
			if !ok {
				ru = &runAgg{}
				byRun[u.run] = ru
			}
			ru.cost += u.cost
			ru.count += u.requests
			if u.agent != "" && (ru.agent == "" || u.first.Before(ru.agentAt)) {
				ru.agent, ru.agentAt = u.agent, u.first
			}
			ru.first = earliest(ru.first, u.first)
			ru.last = latest(ru.last, u.last)
		}
	}
	out.FirstSeen = seenAt(first)
	out.LastSeen = seenAt(last)

	for name, a := range byAgent {
		out.AgentsUsed = append(out.AgentsUsed, UserAgentUsage{
			AgentName:    name,
			TotalCost:    a.cost,
			RequestCount: a.count,
			LastSeen:     seenAt(a.last),
		})
	}
	sort.Slice(out.AgentsUsed, func(i, j int) bool {
		if out.AgentsUsed[i].TotalCost != out.AgentsUsed[j].TotalCost {
			return out.AgentsUsed[i].TotalCost > out.AgentsUsed[j].TotalCost
		}
		return out.AgentsUsed[i].AgentName < out.AgentsUsed[j].AgentName
	})

	for id, ru := range byRun {
		out.RecentRuns = append(out.RecentRuns, UserRunSummary{
			RunID:        id,
			AgentName:    ru.agent,
			TotalCost:    ru.cost,
			RequestCount: ru.count,
			FirstSeen:    seenAt(ru.first),
			LastSeen:     seenAt(ru.last),
		})
	}
	// Most-recent first — operator's typical "what just happened"
	// expectation.
	sortByLastSeen(out.RecentRuns, func(r UserRunSummary) (string, string) { return r.LastSeen, r.RunID })
	// Cap to top 50 by recency; same convention as AgentDetail.
	if len(out.RecentRuns) > 50 {
		out.RecentRuns = out.RecentRuns[:50]
	}

	writeJSON(w, http.StatusOK, out)
}
