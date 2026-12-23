package hooks

import (
	"github.com/maximhq/bifrost/core/schemas"

	"github.com/stakwork/mothership/internal/pluginctx"
	"github.com/stakwork/mothership/internal/pluginlog"
)

// otherCallUsage is the accounting view of the shapes that are neither
// chat, Responses nor an image. Those billed as text tokens price like
// chat; the rest keep the response for the catalog (mediaCost). A shape
// that bills nothing (a file, a list, a job's status) has no usage.
func otherCallUsage(resp *schemas.BifrostResponse) callUsage {
	ef := resp.GetExtraFields()
	call := callUsage{
		usage:    resp.NormalizedUsage(),
		model:    resolvedModel(ef.RoutingInfo.Model, ef),
		provider: extraFieldsProvider(ef),
	}
	switch {
	case resp.RerankResponse != nil,
		resp.SpeechResponse != nil,
		resp.SpeechStreamResponse != nil,
		resp.TranscriptionResponse != nil,
		resp.TranscriptionStreamResponse != nil,
		resp.OCRResponse != nil,
		resp.ContainerCreateResponse != nil,
		resp.VideoGenerationResponse != nil && ef.RequestType != schemas.VideoRetrieveRequest,
		resp.PassthroughResponse != nil && resp.PassthroughResponse.PassthroughUsage != nil:
		call.media = resp
		if call.usage == nil {
			call.usage = &schemas.BifrostLLMUsage{}
		}
	}
	return call
}

// mediaCost prices a call that is not billed as text tokens: an image,
// audio, a rerank, a page of OCR. The per-token tables resolveCost
// reads (model_pricing, the runtime table, the plugin's copy of the
// datasheet) know text rates only, so such a call never goes through
// them. Precedence:
//
//  1. The provider's own cost (xAI's grok-imagine-image: $0.02 an
//     image, reported on every call).
//  2. Bifrost's model catalog, through ctx.CalculateCost: the same
//     datasheet the text path prices from, read by the code that
//     fills the cost column of Bifrost's own logs — text and image
//     tokens at their own rates (gpt-image-1-mini), else per pixel,
//     else per image by size and quality (dall-e-3), per second or
//     character of audio, per page or query, plus any pricing
//     override set in Bifrost.
//  3. $0, with a loud log: such a call is never free, and an unpriced
//     one must show in `docker logs`, not slip past the run's cap.
func mediaCost(ctx *schemas.BifrostContext, call callUsage, dims map[string]string) float64 {
	if u := call.usage; u != nil && u.Cost != nil && u.Cost.TotalCost > 0 {
		return u.Cost.TotalCost
	}
	if ctx != nil {
		if cost := ctx.CalculateCost(call.media); cost > 0 {
			return cost
		}
	}
	tokens := 0
	if call.usage != nil {
		tokens = call.usage.TotalTokens
	}
	pluginlog.Warnf(
		"accounting: no price for %s provider=%q model=%q (run_id=%s, %d tokens) — accumulated as $0; the provider reported no cost and Bifrost's model catalog has no rate for it",
		call.media.GetExtraFields().RequestType, call.provider, call.model, dims[pluginctx.DimRunID], tokens,
	)
	return 0
}
