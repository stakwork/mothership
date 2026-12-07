package adminapi

import (
	"context"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/stakwork/mothership/internal/stats"
)

// withRollups opens a rollup store, backfills it from bf through the
// same logsSource production uses, and installs it as the process-wide
// store for the test.
func withRollups(t *testing.T, bf *fakeBifrost) *stats.Store {
	t.Helper()
	s, err := stats.Open(filepath.Join(t.TempDir(), "stats.db"))
	if err != nil {
		t.Fatal(err)
	}
	c := &logstoreClient{
		base:       bf.srv.URL,
		httpClient: &http.Client{Timeout: 2 * time.Second},
		authHeader: basicAuth(bf.authUser, bf.authPass),
	}
	if err := s.Backfill(context.Background(), logsSource{c}); err != nil {
		t.Fatal(err)
	}
	stats.SetDefault(s)
	t.Cleanup(func() {
		stats.SetDefault(nil)
		_ = s.Close()
	})
	return s
}

func getJSON(t *testing.T, srv interface {
	Client() *http.Client
}, url string) any {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	req.Header.Set("Authorization", "Bearer "+testToken)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: %d %s", url, resp.StatusCode, body)
	}
	var v any
	if err := json.Unmarshal(body, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// sameJSON compares decoded JSON, numbers to a rounding error: the
// rollups add the same costs in another order.
func sameJSON(a, b any) bool {
	switch x := a.(type) {
	case map[string]any:
		y, ok := b.(map[string]any)
		if !ok || len(x) != len(y) {
			return false
		}
		for k := range x {
			if !sameJSON(x[k], y[k]) {
				return false
			}
		}
		return true
	case []any:
		y, ok := b.([]any)
		if !ok || len(x) != len(y) {
			return false
		}
		for i := range x {
			if !sameJSON(x[i], y[i]) {
				return false
			}
		}
		return true
	case float64:
		y, ok := b.(float64)
		return ok && math.Abs(x-y) < 1e-9
	default:
		return a == b
	}
}

var rollupEndpoints = []string{
	"/_plugin/spend/by-agent?window=1h",
	"/_plugin/spend/by-agent?window=1h&user_id=u_alice",
	"/_plugin/spend/by-user?window=1h",
	"/_plugin/spend/by-agent-user?window=1h",
	"/_plugin/spend/by-model?window=1h",
	"/_plugin/histogram/cost?window=1h&bucket=10m&dimension=agent-name",
	"/_plugin/histogram/cost?window=1h&bucket=10m&dimension=user-id&agent_name=coder",
	// The bars the UI asks for on 7d and 30d (chartBucket).
	"/_plugin/histogram/cost?window=7d&bucket=6h&dimension=agent-name",
	"/_plugin/histogram/cost?window=30d&bucket=1d&dimension=agent-name&user_id=u_alice",
	"/_plugin/histogram/tokens?window=1h&bucket=10m&dimension=agent-name",
	"/_plugin/agents/coder/spend?window=1h",
	"/_plugin/users/u_alice/spend?window=1h",
	"/_plugin/agents/coder/runs?window=1h",
	"/_plugin/agents/web-search/runs?window=1h",
	"/_plugin/users/u_alice?window=1h",
	"/_plugin/users/u_bob?window=1h",
}

// The rollups give the same answers the logs do.
func TestRollups_AnswerAsTheLogsDo(t *testing.T) {
	now := time.Now().UTC()
	bf := newFakeBifrost(t, sampleLogs(now))
	srv := newObservabilityTestServer(t, bf)

	fromLogs := map[string]any{}
	for _, ep := range rollupEndpoints {
		fromLogs[ep] = getJSON(t, srv, srv.URL+ep)
	}

	withRollups(t, bf)
	srv2 := newObservabilityTestServer(t, bf)
	for _, ep := range rollupEndpoints {
		got := getJSON(t, srv2, srv2.URL+ep)
		if !sameJSON(got, fromLogs[ep]) {
			a, _ := json.Marshal(got)
			b, _ := json.Marshal(fromLogs[ep])
			t.Errorf("%s\n rollups: %s\n logs:    %s", ep, a, b)
		}
	}
}

// Once the rollups hold the window the endpoints no longer need
// Bifrost at all: no walk, no 200k ceiling, no 5s timeout.
func TestRollups_ServeWithoutBifrost(t *testing.T) {
	now := time.Now().UTC()
	bf := newFakeBifrost(t, sampleLogs(now))
	withRollups(t, bf)
	srv := newObservabilityTestServer(t, bf)
	bf.srv.Close() // Bifrost gone

	var out SpendByAgentResponse
	raw, _ := json.Marshal(getJSON(t, srv, srv.URL+"/_plugin/spend/by-agent?window=1h"))
	_ = json.Unmarshal(raw, &out)
	if len(out.Results) != 2 || out.Results[0].AgentName != "coder" || math.Abs(out.Results[0].TotalCost-0.15) > 1e-9 {
		t.Fatalf("by-agent from rollups = %+v", out)
	}

	// The run lists too: the agent page's runs and the user page.
	var runs AgentRunsResponse
	raw, _ = json.Marshal(getJSON(t, srv, srv.URL+"/_plugin/agents/coder/runs?window=30d"))
	_ = json.Unmarshal(raw, &runs)
	if runs.Total != 1 || runs.Runs[0].RunID != "r1" || runs.Runs[0].RequestCount != 2 || runs.Runs[0].UserID != "u_alice" {
		t.Fatalf("agent runs from rollups = %+v", runs)
	}
	var user UserDetailResponse
	raw, _ = json.Marshal(getJSON(t, srv, srv.URL+"/_plugin/users/u_alice?window=30d"))
	_ = json.Unmarshal(raw, &user)
	if user.RequestCount != 2 || len(user.RecentRuns) != 1 || user.RecentRuns[0].AgentName != "coder" || user.FirstSeen == "" {
		t.Fatalf("user detail from rollups = %+v", user)
	}
}

// A filter the rollups don't keep (run-id) still reads the logs.
func TestRollups_FallBackForPerCallFilters(t *testing.T) {
	now := time.Now().UTC()
	bf := newFakeBifrost(t, sampleLogs(now))
	withRollups(t, bf)
	srv := newObservabilityTestServer(t, bf)

	var out SpendByAgentResponse
	raw, _ := json.Marshal(getJSON(t, srv, srv.URL+"/_plugin/spend/by-agent?window=1h&run_id=r2"))
	_ = json.Unmarshal(raw, &out)
	if len(out.Results) != 1 || out.Results[0].AgentName != "web-search" {
		t.Fatalf("run-scoped by-agent = %+v", out)
	}
	var hist HistogramCostResponse
	raw, _ = json.Marshal(getJSON(t, srv, srv.URL+"/_plugin/histogram/cost?window=1h&bucket=10m&dimension=run-id"))
	_ = json.Unmarshal(raw, &hist)
	if len(hist.Series) != 2 {
		t.Fatalf("run-id histogram = %+v", hist)
	}
}

func TestLogEvent(t *testing.T) {
	until := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	row := func(start time.Time, latencyMs float64, status string) logstoreLog {
		return logstoreLog{
			Timestamp: start.Format(time.RFC3339Nano), Status: status, Latency: latencyMs,
			Provider: "openai", Model: "gpt-x", Cost: 0.25,
			Metadata:   metadataMap{"agent-name": "coder", "user-id": "alice"},
			TokenUsage: &logstoreTokenUsage{PromptTokens: 10, CompletionTokens: 20},
		}
	}
	e, ok := logEvent(row(until.Add(-time.Minute), 1000, "success"), until)
	if !ok || e.Agent != "coder" || e.User != "alice" || e.Requests != 1 || e.Cost != 0.25 || e.TotalTokens != 30 {
		t.Fatalf("finished call = %+v ok=%t", e, ok)
	}
	if e, ok := logEvent(row(until.Add(-time.Minute), 0, "error"), until); !ok || e.Errors != 1 {
		t.Fatalf("errored call = %+v ok=%t", e, ok)
	}
	// Finished after the store began recording: the hook counted it.
	if _, ok := logEvent(row(until.Add(-time.Second), 5000, "success"), until); ok {
		t.Fatal("a call that finished after the cut-over must be left to the live record")
	}
	if _, ok := logEvent(row(until.Add(-time.Hour), 0, "processing"), until); ok {
		t.Fatal("a call still processing must be left out")
	}
}

// The backfill reads small pages with its own timeout: log rows carry
// the calls' messages, and a dashboard-sized page of heavy rows passed
// the 5 s cap, so one day was retried forever.
func TestBackfill_ReadsSmallPages(t *testing.T) {
	bf := newFakeBifrost(t, sampleLogs(time.Now().UTC()))
	withRollups(t, bf)
	if bf.maxLimit != backfillPageSize {
		t.Fatalf("backfill asked for pages of %d rows, want %d", bf.maxLimit, backfillPageSize)
	}
	c := &logstoreClient{httpClient: &http.Client{Timeout: logstoreTimeout}}
	if got := c.withTimeout(backfillTimeout).httpClient.Timeout; got != backfillTimeout {
		t.Fatalf("backfill client timeout %s, want %s", got, backfillTimeout)
	}
	if c.httpClient.Timeout != logstoreTimeout {
		t.Fatal("withTimeout changed the dashboard client")
	}
}
