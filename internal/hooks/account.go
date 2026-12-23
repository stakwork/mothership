package hooks

import (
	"time"

	"github.com/maximhq/bifrost/core/schemas"

	"github.com/stakwork/mothership/internal/auth"
	"github.com/stakwork/mothership/internal/pluginctx"
	"github.com/stakwork/mothership/internal/stats"
	"github.com/stakwork/mothership/internal/tlog"
)

// account is the one place a finished call is counted, from
// PostLLMHook or the accounting stream chunk, under MarkAccounted so a
// call is counted once:
//
//   - always, into the usage rollups (internal/stats) that the
//     dashboard's spend and histogram endpoints read;
//   - when a macaroon verified, into the phase-6 accumulators and the
//     phase-12 transparency log.
//
// status is tlog.StatusOK or tlog.StatusError; an errored call counts
// as a request with an error, and costs what the provider billed for it.
func account(ctx *schemas.BifrostContext, call callUsage, costUSD float64, status string) {
	failed := status == tlog.StatusError
	stats.Record(statsEvent(ctx, call, costUSD, failed))

	claims := pluginctx.VerifiedClaims(ctx)
	if claims == nil {
		return
	}
	tools := call.tools
	if failed {
		tools = nil
	}
	auth.ApplyToLLMPost(claims, costUSD, tools)
	appendTlogLeaf(ctx, claims, call, costUSD, status)
}

// statsEvent is the rollup view of one call: started when the request
// arrived (the time Bifrost stamps on its log row), attributed to the
// call's dims.
func statsEvent(ctx *schemas.BifrostContext, call callUsage, costUSD float64, failed bool) stats.Event {
	dims := pluginctx.Dims(ctx)
	e := stats.Event{
		Time: time.Now().Add(-pluginctx.Elapsed(ctx)),
		Run:  dims[pluginctx.DimRunID],
		Dims: stats.Dims{
			Agent:    dims[pluginctx.DimAgentName],
			User:     dims[pluginctx.DimUserID],
			Provider: call.provider,
			Model:    call.model,
		},
		Usage: stats.Usage{Requests: 1, Cost: costUSD},
	}
	if failed {
		e.Errors = 1
	}
	if u := call.usage; u != nil {
		e.PromptTokens = int64(u.PromptTokens)
		e.CompletionTokens = int64(u.CompletionTokens)
		e.TotalTokens = int64(u.TotalTokens)
		if e.TotalTokens == 0 {
			e.TotalTokens = e.PromptTokens + e.CompletionTokens
		}
	}
	return e
}

// errorCallUsage names the provider and model an errored call was sent
// to, from the error's routing info, so it lands beside that model's
// successful calls in the rollups. Its usage is what Bifrost says the
// provider had processed when the call failed or was cancelled
// (reported, or estimated from the chunks received), if anything.
func errorCallUsage(call callUsage, ef *schemas.BifrostErrorExtraFields) callUsage {
	if ef == nil {
		return call
	}
	if call.usage == nil {
		call.usage = ef.BilledUsage
	}
	if call.provider == "" {
		call.provider = string(ef.RoutingInfo.Provider)
		if call.provider == "" {
			call.provider = string(ef.Provider)
		}
	}
	if call.model == "" {
		call.model = ef.RoutingInfo.Model
		if call.model == "" {
			call.model = ef.ResolvedModelUsed
		}
	}
	return call
}
