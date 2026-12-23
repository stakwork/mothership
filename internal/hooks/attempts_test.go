package hooks

import (
	"math"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/maximhq/bifrost/core/schemas"

	"github.com/stakwork/mothership/internal/auth"
	"github.com/stakwork/mothership/internal/tlog"
)

// Bifrost can call several providers for one request, on one context,
// and bills each attempt. So do the accumulators.

func gptxFields(rt schemas.RequestType) schemas.BifrostResponseExtraFields {
	return schemas.BifrostResponseExtraFields{
		RequestType: rt,
		RoutingInfo: schemas.RoutingInfo{Provider: schemas.OpenAI, Model: "gpt-x"},
	}
}

// $0.50 at priceGPTX's rates.
func gptxUsage() *schemas.BifrostLLMUsage {
	return &schemas.BifrostLLMUsage{PromptTokens: 100, CompletionTokens: 400, TotalTokens: 500}
}

func gptxResponse(rt schemas.RequestType) *schemas.BifrostResponse {
	return &schemas.BifrostResponse{ChatResponse: &schemas.BifrostChatResponse{
		Model: "gpt-x", Usage: gptxUsage(), ExtraFields: gptxFields(rt),
	}}
}

func gptxError(billed *schemas.BifrostLLMUsage) *schemas.BifrostError {
	return &schemas.BifrostError{
		Error: &schemas.ErrorField{Message: "cancelled"},
		ExtraFields: schemas.BifrostErrorExtraFields{
			RoutingInfo: schemas.RoutingInfo{Provider: schemas.OpenAI, Model: "gpt-x"},
			BilledUsage: billed,
		},
	}
}

func post(t *testing.T, ctx *schemas.BifrostContext, resp *schemas.BifrostResponse, bfErr *schemas.BifrostError) {
	t.Helper()
	if _, _, err := LLMPost(ctx, resp, bfErr); err != nil {
		t.Fatal(err)
	}
}

func wantRun(t *testing.T, mr *miniredis.Miniredis, cost float64, steps string) {
	t.Helper()
	auth.WaitForAccumulatorsForTest()
	if got := hashFloat(mr, "bifrost:cost:run:r_resp"); math.Abs(got-cost) >= 1e-9 {
		t.Errorf("cost:run = %v, want %v", got, cost)
	}
	if got := mr.HGet("bifrost:steps:run:r_resp", "total"); got != steps {
		t.Errorf("steps:run = %q, want %s", got, steps)
	}
}

// The last chunk of a stream is accounted when Bifrost produces it,
// written to a client or not; writing it does not count it again.
func TestLLMPost_StreamEnd_Accounts(t *testing.T) {
	chunks := map[string]struct {
		resp  *schemas.BifrostResponse
		chunk *schemas.BifrostStreamChunk
	}{}
	chat := gptxResponse(schemas.ChatCompletionStreamRequest)
	chunks["chat"] = struct {
		resp  *schemas.BifrostResponse
		chunk *schemas.BifrostStreamChunk
	}{chat, &schemas.BifrostStreamChunk{BifrostChatResponse: chat.ChatResponse}}
	completed := &schemas.BifrostResponsesStreamResponse{
		Type: schemas.ResponsesStreamResponseTypeCompleted,
		Response: &schemas.BifrostResponsesResponse{
			Model: "gpt-x",
			Usage: &schemas.ResponsesResponseUsage{InputTokens: 100, OutputTokens: 400, TotalTokens: 500},
		},
		ExtraFields: gptxFields(schemas.ResponsesStreamRequest),
	}
	chunks["responses"] = struct {
		resp  *schemas.BifrostResponse
		chunk *schemas.BifrostStreamChunk
	}{
		&schemas.BifrostResponse{ResponsesStreamResponse: completed},
		&schemas.BifrostStreamChunk{BifrostResponsesStreamResponse: completed},
	}

	for name, c := range chunks {
		t.Run(name, func(t *testing.T) {
			mr := newMiniRedis(t)
			priceGPTX(t)
			ctx := newClaimsContext()
			ctx.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
			post(t, ctx, c.resp, nil)
			wantRun(t, mr, 0.5, "1")
			if _, err := StreamChunk(ctx, streamReq, c.chunk); err != nil {
				t.Fatal(err)
			}
			wantRun(t, mr, 0.5, "1")
		})
	}
}

// A call that ends in an error costs what the provider had processed.
func TestErroredCall_CostsItsBilledUsage(t *testing.T) {
	t.Run("LLMPost", func(t *testing.T) {
		mr, l := newMiniRedis(t), newTestTlog(t)
		priceGPTX(t)
		post(t, newClaimsContext(), nil, gptxError(gptxUsage()))
		wantRun(t, mr, 0.5, "1")
		leaves := leavesOf(t, l)
		if len(leaves) != 1 || leaves[0].Status != tlog.StatusError || leaves[0].CostUSD != 0.5 || leaves[0].CompletionTokens != 400 {
			t.Errorf("leaves = %+v", leaves)
		}
	})
	t.Run("StreamChunk", func(t *testing.T) {
		mr := newMiniRedis(t)
		priceGPTX(t)
		chunk := &schemas.BifrostStreamChunk{BifrostError: gptxError(gptxUsage())}
		if _, err := StreamChunk(newClaimsContext(), streamReq, chunk); err != nil {
			t.Fatal(err)
		}
		wantRun(t, mr, 0.5, "1")
	})
}

func TestFallback_AccountedAsItsOwnCall(t *testing.T) {
	mr := newMiniRedis(t)
	priceGPTX(t)
	ctx := newClaimsContext()
	chat := &schemas.BifrostRequest{RequestType: schemas.ChatCompletionRequest, ChatRequest: &schemas.BifrostChatRequest{}}

	for _, attempt := range []struct {
		resp *schemas.BifrostResponse
		err  *schemas.BifrostError
	}{{nil, gptxError(nil)}, {gptxResponse(schemas.ChatCompletionRequest), nil}} {
		if _, stop, err := LLMPre(ctx, chat); stop != nil || err != nil {
			t.Fatalf("LLMPre = %+v, %v", stop, err)
		}
		post(t, ctx, attempt.resp, attempt.err)
	}
	wantRun(t, mr, 0.5, "2")
}

func TestRetry_AccountedAsItsOwnCall(t *testing.T) {
	mr := newMiniRedis(t)
	priceGPTX(t)
	ctx := newClaimsContext()
	ctx.SetValue(schemas.BifrostContextKeyNumberOfRetries, 0)
	post(t, ctx, nil, gptxError(gptxUsage()))
	ctx.SetValue(schemas.BifrostContextKeyNumberOfRetries, 1)
	post(t, ctx, gptxResponse(schemas.ChatCompletionRequest), nil)
	wantRun(t, mr, 1, "2")
}
