package hooks

import (
	"github.com/maximhq/bifrost/core/schemas"
)

// imageCallUsage is the accounting view of an image generation, edit
// or variation (Bifrost answers all three with the image generation
// shape). resp is the response as Bifrost's catalog prices it: the
// whole BifrostResponse for a non-streaming call, the completed
// event wrapped in one for a stream. u is the provider's usage, nil
// when it reported none (a model priced per image may not).
//
// The usage is never nil for an image call: the gates downstream
// read a nil usage as "nothing to account", and an image priced per
// image costs money with no tokens at all.
func imageCallUsage(
	resp *schemas.BifrostResponse,
	u *schemas.ImageUsage,
	wireModel string,
	ef *schemas.BifrostResponseExtraFields,
) callUsage {
	return callUsage{
		usage:    imageLLMUsage(u),
		model:    resolvedModel(wireModel, ef),
		provider: extraFieldsProvider(ef),
		media:    resp,
	}
}

// imageLLMUsage maps an ImageUsage onto the chat-shaped usage the log
// line and the transparency log read: input tokens (text, and input
// images where the provider counts them) as prompt, output tokens
// (the generated images) as completion. The provider's cost rides
// along: xAI reports cost_in_usd_ticks, which core normalizes into
// Cost; a copy is normalized here too so a path that skipped it
// still bills what the provider said, without mutating the response.
func imageLLMUsage(u *schemas.ImageUsage) *schemas.BifrostLLMUsage {
	if u == nil {
		return &schemas.BifrostLLMUsage{}
	}
	c := u.DeepCopy()
	c.NormalizeProviderCost()
	usage := &schemas.BifrostLLMUsage{
		PromptTokens:     c.InputTokens,
		CompletionTokens: c.OutputTokens,
		TotalTokens:      c.TotalTokens,
		Cost:             c.Cost,
	}
	if usage.TotalTokens == 0 {
		usage.TotalTokens = usage.PromptTokens + usage.CompletionTokens
	}
	return usage
}

// isImageStreamCompleted reports whether an image stream event closes
// an image: the event that carries the call's usage (OpenAI sends it
// once, after the last image) and the one an image stream is
// accounted on.
func isImageStreamCompleted(t schemas.ImageEventType) bool {
	return t == schemas.ImageGenerationEventTypeCompleted || t == schemas.ImageEditEventTypeCompleted
}
