package hooks

import (
	"context"
	"math"
	"path/filepath"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"

	"github.com/stakwork/mothership/internal/auth"
	"github.com/stakwork/mothership/internal/pluginctx"
	"github.com/stakwork/mothership/internal/stats"
)

// openStats installs a fresh process-wide rollup store for one test,
// holding every window (as after a finished backfill).
func openStats(t *testing.T) *stats.Store {
	t.Helper()
	s, err := stats.Open(filepath.Join(t.TempDir(), "stats.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Backfill(context.Background(), noHistory{}); err != nil {
		t.Fatal(err)
	}
	stats.SetDefault(s)
	t.Cleanup(func() {
		stats.SetDefault(nil)
		_ = s.Close()
	})
	return s
}

type noHistory struct{}

func (noHistory) Oldest(context.Context) (time.Time, bool, error) { return time.Time{}, false, nil }
func (noHistory) Events(context.Context, time.Time, time.Time, time.Time) ([]stats.Event, error) {
	return nil, nil
}

func rollupTotal(t *testing.T, s *stats.Store) (stats.Usage, []stats.Row) {
	t.Helper()
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	rows, err := s.Query(context.Background(), stats.Query{
		Start: time.Now().Add(-time.Hour), End: time.Now().Add(time.Minute),
		Group: []stats.Field{stats.Agent, stats.User, stats.Provider, stats.Model},
	})
	if err != nil {
		t.Fatal(err)
	}
	var u stats.Usage
	for _, r := range rows {
		u.Requests += r.Requests
		u.Errors += r.Errors
		u.Cost += r.Cost
		u.TotalTokens += r.TotalTokens
	}
	return u, rows
}

// newDimsContext is a request with dim headers and NO verified
// macaroon: shadow mode, or a caller that sends none.
func newDimsContext() *schemas.BifrostContext {
	ctx := schemas.NewBifrostContext(context.Background(), time.Time{})
	pluginctx.SetDims(ctx, map[string]string{
		pluginctx.DimAgentName: "coder",
		pluginctx.DimUserID:    "alice",
		pluginctx.DimRunID:     "run-1",
	})
	return ctx
}

func priceGPTX(t *testing.T) {
	t.Helper()
	auth.SetConfigForTest(auth.Config{ModelPricing: map[string]auth.ModelPrice{
		"gpt-x": {InputPerMTok: 1000, OutputPerMTok: 1000},
	}})
	t.Cleanup(func() { auth.SetConfigForTest(auth.Config{}) })
}

func TestLLMPost_RecordsRollupWithoutClaims(t *testing.T) {
	s := openStats(t)
	priceGPTX(t)
	ctx := newDimsContext()
	resp := &schemas.BifrostResponse{ChatResponse: &schemas.BifrostChatResponse{
		Model: "gpt-x",
		Usage: &schemas.BifrostLLMUsage{PromptTokens: 100, CompletionTokens: 400, TotalTokens: 500},
		ExtraFields: schemas.BifrostResponseExtraFields{
			RequestType: schemas.ChatCompletionRequest,
			RoutingInfo: schemas.RoutingInfo{Provider: schemas.OpenAI, Model: "gpt-x"},
		},
	}}
	if _, _, err := LLMPost(ctx, resp, nil); err != nil {
		t.Fatal(err)
	}
	// A second firing for the same request must not count again.
	if _, _, err := LLMPost(ctx, resp, nil); err != nil {
		t.Fatal(err)
	}

	got, rows := rollupTotal(t, s)
	if got.Requests != 1 || math.Abs(got.Cost-0.5) > 1e-9 || got.TotalTokens != 500 {
		t.Fatalf("rollup = %+v, want 1 request, $0.5, 500 tokens", got)
	}
	r := rows[0]
	if r.Agent != "coder" || r.User != "alice" || r.Provider != "openai" || r.Model != "gpt-x" {
		t.Fatalf("dims = %+v", r.Dims)
	}
	runs, err := s.Runs(context.Background(), stats.RunQuery{Start: time.Now().Add(-time.Hour), End: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if len(runs) != 1 || runs[0].Run != "run-1" || runs[0].Requests != 1 || runs[0].First.IsZero() {
		t.Fatalf("run rollup = %+v", runs)
	}
}

func TestStreamChunk_RecordsRollupWithoutClaims(t *testing.T) {
	s := openStats(t)
	priceGPTX(t)
	ctx := newDimsContext()
	req := &schemas.HTTPRequest{Path: "/v1/chat/completions"}
	final := &schemas.BifrostStreamChunk{BifrostChatResponse: &schemas.BifrostChatResponse{
		Model: "gpt-x",
		Usage: &schemas.BifrostLLMUsage{PromptTokens: 100, CompletionTokens: 400, TotalTokens: 500},
		ExtraFields: schemas.BifrostResponseExtraFields{
			RequestType: schemas.ChatCompletionStreamRequest,
			RoutingInfo: schemas.RoutingInfo{Provider: schemas.OpenAI, Model: "gpt-x"},
		},
	}}
	// The set-up firing carries no usage and must leave the slot.
	setup := &schemas.BifrostResponse{ChatResponse: &schemas.BifrostChatResponse{
		Model:       "gpt-x",
		ExtraFields: schemas.BifrostResponseExtraFields{RequestType: schemas.ChatCompletionStreamRequest},
	}}
	if _, _, err := LLMPost(ctx, setup, nil); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ { // a provider repeating usage counts once
		if _, err := StreamChunk(ctx, req, final); err != nil {
			t.Fatal(err)
		}
	}
	got, _ := rollupTotal(t, s)
	if got.Requests != 1 || math.Abs(got.Cost-0.5) > 1e-9 {
		t.Fatalf("rollup = %+v, want 1 request, $0.5", got)
	}
}

func TestLLMPost_RecordsErroredCall(t *testing.T) {
	s := openStats(t)
	ctx := newDimsContext()
	bfErr := &schemas.BifrostError{
		Error: &schemas.ErrorField{Message: "rate limited"},
		ExtraFields: schemas.BifrostErrorExtraFields{
			RoutingInfo: schemas.RoutingInfo{Provider: schemas.Anthropic, Model: "sonnet"},
		},
	}
	if _, _, err := LLMPost(ctx, nil, bfErr); err != nil {
		t.Fatal(err)
	}
	got, rows := rollupTotal(t, s)
	if got.Requests != 1 || got.Errors != 1 || got.Cost != 0 {
		t.Fatalf("rollup = %+v, want 1 request, 1 error, $0", got)
	}
	if rows[0].Provider != "anthropic" || rows[0].Model != "sonnet" {
		t.Fatalf("errored call attributed to %+v", rows[0].Dims)
	}
}

// With a macaroon the same call feeds the rollups AND the phase-6
// accumulators, once each.
func TestLLMPost_WithClaims_RecordsBoth(t *testing.T) {
	s := openStats(t)
	mr := newMiniRedis(t)
	priceGPTX(t)
	ctx := newClaimsContext()
	resp := &schemas.BifrostResponse{ChatResponse: &schemas.BifrostChatResponse{
		Model: "gpt-x",
		Usage: &schemas.BifrostLLMUsage{PromptTokens: 100, CompletionTokens: 400, TotalTokens: 500},
		ExtraFields: schemas.BifrostResponseExtraFields{
			RequestType: schemas.ChatCompletionRequest,
			RoutingInfo: schemas.RoutingInfo{Provider: schemas.OpenAI, Model: "gpt-x"},
		},
	}}
	if _, _, err := LLMPost(ctx, resp, nil); err != nil {
		t.Fatal(err)
	}
	waitForAccounting(t, mr, 0.5, nil)
	if got, _ := rollupTotal(t, s); got.Requests != 1 || math.Abs(got.Cost-0.5) > 1e-9 {
		t.Fatalf("rollup = %+v", got)
	}
}
