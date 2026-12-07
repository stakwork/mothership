package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

// fakeProviders is bifrost's GET/PUT /api/providers/{p}, holding each
// provider's answer as raw JSON and recording each PUT body.
type fakeProviders struct {
	t       *testing.T
	answers map[string]string
	puts    map[string]map[string]json.RawMessage
	putCode int
}

func (f *fakeProviders) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if user, pass, ok := r.BasicAuth(); !ok || user != "admin" || pass != "secret" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if r.URL.Path == "/api/providers" && r.Method == http.MethodGet {
		var list []map[string]string
		for _, name := range slices.Sorted(maps.Keys(f.answers)) {
			list = append(list, map[string]string{"name": name})
		}
		json.NewEncoder(w).Encode(map[string]any{"providers": list, "total": len(list)})
		return
	}
	name := strings.TrimPrefix(r.URL.Path, "/api/providers/")
	answer, ok := f.answers[name]
	if !ok {
		http.Error(w, `{"error":"Provider not found"}`, http.StatusNotFound)
		return
	}
	switch r.Method {
	case http.MethodGet:
		io.WriteString(w, answer)
	case http.MethodPut:
		var body map[string]json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			f.t.Fatalf("PUT %s: %v", name, err)
		}
		f.puts[name] = body
		// Bifrost's ValidateCustomProviderUpdate.
		if strings.Contains(answer, `"custom_provider_config"`) && body["custom_provider_config"] == nil {
			http.Error(w, `{"error":{"message":"Invalid custom provider config: custom_provider_config cannot be removed after creation"}}`, http.StatusBadRequest)
			return
		}
		if f.putCode != 0 {
			http.Error(w, `{"error":"Concurrency must be greater than 0"}`, f.putCode)
			return
		}
		io.WriteString(w, answer)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func newFakeProviders(t *testing.T, answers map[string]string) (*fakeProviders, adminAPI) {
	f := &fakeProviders{t: t, answers: answers, puts: map[string]map[string]json.RawMessage{}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, adminAPI{base: srv.URL, user: "admin", pass: "secret", client: srv.Client()}
}

// geminiAnswer is GET /api/providers/gemini on bifrost v2.6.0 for a
// provider seeded from config.json with no network_config: every field
// at its default, the idle timeout included.
const geminiAnswer = `{
  "name": "gemini",
  "network_config": {
    "base_url": "https://generativelanguage.googleapis.com/v1beta",
    "extra_headers": {"x-team": "<redacted>"},
    "extra_headers_secret_vars": {"x-team": {"value": "<redacted>"}},
    "default_request_timeout_in_seconds": 300,
    "max_retries": 0,
    "retry_backoff_initial": 500,
    "retry_backoff_max": 5000,
    "stream_idle_timeout_in_seconds": 120,
    "keep_alive_timeout_in_seconds": 30,
    "a_field_from_a_later_bifrost": {"on": true}
  },
  "concurrency_and_buffer_size": {"concurrency": 1000, "buffer_size": 5000},
  "proxy_config": null,
  "config_hash": "abc"
}`

func TestRaiseStreamIdleTimeoutSendsTheNetworkConfigBackWithTheFloor(t *testing.T) {
	f, api := newFakeProviders(t, map[string]string{"gemini": geminiAnswer})
	from, err := raiseStreamIdleTimeout(context.Background(), api, "gemini", 600)
	if err != nil {
		t.Fatal(err)
	}
	if from != 120 {
		t.Fatalf("replaced %d, want 120", from)
	}
	put := f.puts["gemini"]
	if put == nil {
		t.Fatal("no PUT")
	}
	if len(put) != 2 {
		t.Fatalf("PUT carries %d fields, want network_config and concurrency_and_buffer_size only (a keys field is refused, an omitted block is kept): %v", len(put), put)
	}
	var nc map[string]json.RawMessage
	if err := json.Unmarshal(put["network_config"], &nc); err != nil {
		t.Fatal(err)
	}
	if got := string(nc["stream_idle_timeout_in_seconds"]); got != "600" {
		t.Fatalf("stream_idle_timeout_in_seconds = %s, want 600", got)
	}
	if _, ok := nc["extra_headers_secret_vars"]; ok {
		t.Fatal("extra_headers_secret_vars is only in answers and must not be sent back")
	}
	var answer struct {
		NetworkConfig map[string]json.RawMessage `json:"network_config"`
	}
	if err := json.Unmarshal([]byte(geminiAnswer), &answer); err != nil {
		t.Fatal(err)
	}
	for k, v := range answer.NetworkConfig {
		if k == "extra_headers_secret_vars" || k == "stream_idle_timeout_in_seconds" {
			continue
		}
		if !jsonEqual(t, nc[k], v) {
			t.Fatalf("network_config.%s sent back as %s, read as %s", k, nc[k], v)
		}
	}
	if !jsonEqual(t, put["concurrency_and_buffer_size"], json.RawMessage(`{"concurrency": 1000, "buffer_size": 5000}`)) {
		t.Fatalf("concurrency_and_buffer_size = %s", put["concurrency_and_buffer_size"])
	}
}

func TestRaiseStreamIdleTimeoutSendsACustomProvidersConfigBack(t *testing.T) {
	custom := `{"is_key_less":false,"base_provider_type":"openai","request_path_overrides":{"image_generation":"/v1/images"},"does_not_send_done_marker":false,"wait_for_usage":false}`
	f, api := newFakeProviders(t, map[string]string{
		"openrouter-images": `{"network_config":{"base_url":"https://openrouter.ai/api","stream_idle_timeout_in_seconds":120},` +
			`"concurrency_and_buffer_size":{"concurrency":1,"buffer_size":1},"custom_provider_config":` + custom + `}`,
	})
	from, err := raiseStreamIdleTimeout(context.Background(), api, "openrouter-images", 600)
	if err != nil || from != 120 {
		t.Fatalf("got %d, %v; want 120, nil", from, err)
	}
	if !jsonEqual(t, f.puts["openrouter-images"]["custom_provider_config"], json.RawMessage(custom)) {
		t.Fatalf("custom_provider_config = %s, want it as read", f.puts["openrouter-images"]["custom_provider_config"])
	}
}

func TestRaiseStreamIdleTimeoutSetsAnAbsentValue(t *testing.T) {
	f, api := newFakeProviders(t, map[string]string{
		"xai": `{"network_config":null,"concurrency_and_buffer_size":{"concurrency":1,"buffer_size":1}}`,
	})
	from, err := raiseStreamIdleTimeout(context.Background(), api, "xai", 600)
	if err != nil || from != 0 {
		t.Fatalf("got %d, %v; want 0, nil", from, err)
	}
	if got := string(f.puts["xai"]["network_config"]); got != `{"stream_idle_timeout_in_seconds":600}` {
		t.Fatalf("network_config = %s", got)
	}
}

func TestRaiseStreamIdleTimeoutKeepsAHigherValue(t *testing.T) {
	f, api := newFakeProviders(t, map[string]string{
		"openai": `{"network_config":{"stream_idle_timeout_in_seconds":900},"concurrency_and_buffer_size":{"concurrency":1,"buffer_size":1}}`,
		"gemini": `{"network_config":{"stream_idle_timeout_in_seconds":600},"concurrency_and_buffer_size":{"concurrency":1,"buffer_size":1}}`,
	})
	for _, p := range []string{"openai", "gemini"} {
		from, err := raiseStreamIdleTimeout(context.Background(), api, p, 600)
		if err != nil || from != -1 {
			t.Fatalf("%s: got %d, %v; want -1, nil", p, from, err)
		}
	}
	if len(f.puts) != 0 {
		t.Fatalf("wrote %v, want nothing", f.puts)
	}
}

func TestRaiseStreamIdleTimeoutSkipsAMissingProvider(t *testing.T) {
	f, api := newFakeProviders(t, map[string]string{})
	from, err := raiseStreamIdleTimeout(context.Background(), api, "openrouter", 600)
	if err != nil || from != -1 {
		t.Fatalf("got %d, %v; want -1, nil", from, err)
	}
	if len(f.puts) != 0 {
		t.Fatal("wrote a provider the gateway does not have")
	}
}

func TestRaiseStreamIdleTimeoutReportsARefusal(t *testing.T) {
	f, api := newFakeProviders(t, map[string]string{"gemini": geminiAnswer})
	f.putCode = http.StatusBadRequest
	_, err := raiseStreamIdleTimeout(context.Background(), api, "gemini", 600)
	if err == nil || !strings.Contains(err.Error(), "400") || !strings.Contains(err.Error(), "Concurrency") {
		t.Fatalf("err = %v, want the 400 and bifrost's reason", err)
	}
}

func TestRaiseStreamIdleTimeoutsRaisesEveryProvider(t *testing.T) {
	low := `{"network_config":{"stream_idle_timeout_in_seconds":120},"concurrency_and_buffer_size":{"concurrency":1,"buffer_size":1}}`
	f, api := newFakeProviders(t, map[string]string{
		"anthropic": low,
		"gemini":    geminiAnswer,
		"maple":     low,
		"openai":    `{"network_config":{"stream_idle_timeout_in_seconds":900},"concurrency_and_buffer_size":{"concurrency":1,"buffer_size":1}}`,
	})
	var buf bytes.Buffer
	raiseStreamIdleTimeouts(context.Background(), log.New(&buf, "", 0), api, 600)
	if got := slices.Sorted(maps.Keys(f.puts)); !slices.Equal(got, []string{"anthropic", "gemini", "maple"}) {
		t.Fatalf("wrote %v, want every provider below 600 s", got)
	}
	want := "stream idle timeout of anthropic raised from 120s to 600s\n" +
		"stream idle timeout of gemini raised from 120s to 600s\n" +
		"stream idle timeout of maple raised from 120s to 600s\n"
	if buf.String() != want {
		t.Fatalf("log = %q, want %q", buf.String(), want)
	}
}

func TestRaiseStreamIdleTimeoutsLogsAFailure(t *testing.T) {
	f, api := newFakeProviders(t, map[string]string{"gemini": geminiAnswer})
	api.pass = "wrong"
	var buf bytes.Buffer
	raiseStreamIdleTimeouts(context.Background(), log.New(&buf, "", 0), api, 600)
	if !strings.Contains(buf.String(), "ERROR: stream idle timeouts not raised") || !strings.Contains(buf.String(), "401") {
		t.Fatalf("log = %q", buf.String())
	}

	api.pass = "secret"
	f.putCode = http.StatusBadRequest
	buf.Reset()
	raiseStreamIdleTimeouts(context.Background(), log.New(&buf, "", 0), api, 600)
	if !strings.Contains(buf.String(), "ERROR: stream idle timeout of gemini not raised") || !strings.Contains(buf.String(), "400") {
		t.Fatalf("log = %q", buf.String())
	}
}
