package hooks

import (
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
)

// flatCatalog prices every response it is handed at $0.25.
type flatCatalog struct{ fakeCatalog }

func (*flatCatalog) CalculateRequestCost(*schemas.BifrostContext, *schemas.BifrostResponse) float64 {
	return 0.25
}

func TestLLMPost_EveryBillableShapeIsPriced(t *testing.T) {
	completed := schemas.VideoStatusCompleted
	cases := map[string]struct {
		resp *schemas.BifrostResponse
		want float64
	}{
		// Text tokens: priced from the same tables as chat ($0.50).
		"text completion": {&schemas.BifrostResponse{TextCompletionResponse: &schemas.BifrostTextCompletionResponse{
			Usage: gptxUsage(), ExtraFields: gptxFields(schemas.TextCompletionRequest)}}, 0.5},
		"embedding": {&schemas.BifrostResponse{EmbeddingResponse: &schemas.BifrostEmbeddingResponse{
			Usage: gptxUsage(), ExtraFields: gptxFields(schemas.EmbeddingRequest)}}, 0.5},
		// The rest: priced by Bifrost's catalog.
		"rerank": {&schemas.BifrostResponse{RerankResponse: &schemas.BifrostRerankResponse{
			ExtraFields: gptxFields(schemas.RerankRequest)}}, 0.25},
		"speech": {&schemas.BifrostResponse{SpeechResponse: &schemas.BifrostSpeechResponse{
			ExtraFields: gptxFields(schemas.SpeechRequest)}}, 0.25},
		"transcription": {&schemas.BifrostResponse{TranscriptionResponse: &schemas.BifrostTranscriptionResponse{
			ExtraFields: gptxFields(schemas.TranscriptionRequest)}}, 0.25},
		"ocr": {&schemas.BifrostResponse{OCRResponse: &schemas.BifrostOCRResponse{
			ExtraFields: gptxFields(schemas.OCRRequest)}}, 0.25},
		"video": {&schemas.BifrostResponse{VideoGenerationResponse: &schemas.BifrostVideoGenerationResponse{
			Status: completed, ExtraFields: gptxFields(schemas.VideoGenerationRequest)}}, 0.25},
		"passthrough": {&schemas.BifrostResponse{PassthroughResponse: &schemas.BifrostPassthroughResponse{
			PassthroughUsage: &schemas.BifrostPassthroughUsage{}, ExtraFields: gptxFields(schemas.PassthroughRequest)}}, 0.25},
		// Reads bill nothing.
		"video status": {&schemas.BifrostResponse{VideoGenerationResponse: &schemas.BifrostVideoGenerationResponse{
			Status: completed, ExtraFields: gptxFields(schemas.VideoRetrieveRequest)}}, 0},
		"passthrough read": {&schemas.BifrostResponse{PassthroughResponse: &schemas.BifrostPassthroughResponse{
			ExtraFields: gptxFields(schemas.PassthroughRequest)}}, 0},
		"file list": {&schemas.BifrostResponse{FileListResponse: &schemas.BifrostFileListResponse{
			ExtraFields: gptxFields(schemas.FileListRequest)}}, 0},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			mr := newMiniRedis(t)
			priceGPTX(t)
			post(t, withCatalog(newClaimsContext(), &flatCatalog{}), c.resp, nil)
			wantRun(t, mr, c.want, "1")
		})
	}
}
