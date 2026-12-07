package main

// A stream idle timeout of at least 600 s on every provider, so a model
// may go quiet for minutes inside one streamed answer.
//
// Bifrost closes a stream that sends no bytes for the provider's
// network_config.stream_idle_timeout_in_seconds, 120 s when unset
// (core/providers/utils DefaultStreamIdleTimeout). Gemini sends a
// function call's arguments in one piece, once it has finished them, so
// a tool call that writes a 40 KB file is two minutes of silence and
// fails with "stream idle timeout: no data received within configured
// window". A reasoning model that thinks without streaming its thoughts
// is silent the same way. Every provider gets the same floor, whatever
// its models do.
//
// Not in data/config.json, on purpose. Bifrost hashes each provider's
// entry in the file and stores the hash with the provider. When a boot
// finds the file's hash changed, the file's entry replaces the stored
// one, keys included (transports/bifrost-http/lib/config.go,
// mergeProviderWithHash and mergeProviderKeys). A box's keys were
// written through the API into the file's env.* slots, so changing a
// built-in provider's entry would put the empty env.* value back on
// every box at its next start. PUT /api/providers/{p} replaces only
// network_config and concurrency_and_buffer_size, keeps the keys and
// keeps the stored hash, so the value it writes survives restarts.
//
// So once bifrost-http is up, the wrapper reads each provider the gateway
// has and, when its timeout is below streamIdleFloor, writes its
// network_config back with that one field raised. A higher value set
// from the dashboard is kept, a provider added later gets it at the next
// start, and a failure is logged and tried again at the next start.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// streamIdleFloor is the least stream idle timeout, in seconds, the
// wrapper leaves on each provider. Ten minutes covers a tool call of
// about 200 KB from Gemini (about 3 s per KB).
const streamIdleFloor = 600

// adminAPI calls bifrost-http's admin API on loopback.
type adminAPI struct {
	base       string
	user, pass string
	client     *http.Client
}

func adminAPIFromEnv(getenv func(string) string) adminAPI {
	return adminAPI{
		base:   bifrostUpstream,
		user:   getenv("BIFROST_ADMIN_USER"),
		pass:   getenv("BIFROST_ADMIN_PASS"),
		client: &http.Client{Timeout: time.Minute},
	}
}

// do sends body (when not nil) as JSON and returns the status and the
// response body.
func (a adminAPI) do(ctx context.Context, method, path string, body any) (int, []byte, error) {
	var r io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		r = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, a.base+path, r)
	if err != nil {
		return 0, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if a.user != "" || a.pass != "" {
		req.SetBasicAuth(a.user, a.pass)
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, data, err
}

// raiseStreamIdleTimeouts runs raiseStreamIdleTimeout for every provider
// the gateway has and logs what it did.
func raiseStreamIdleTimeouts(ctx context.Context, logger *log.Logger, api adminAPI, floor int) {
	providers, err := listProviders(ctx, api)
	if err != nil {
		logger.Printf("ERROR: stream idle timeouts not raised (tried again at the next start): %v", err)
		return
	}
	for _, p := range providers {
		from, err := raiseStreamIdleTimeout(ctx, api, p, floor)
		switch {
		case err != nil:
			logger.Printf("ERROR: stream idle timeout of %s not raised (tried again at the next start): %v", p, err)
		case from >= 0:
			logger.Printf("stream idle timeout of %s raised from %s to %ds", p, describeIdle(from), floor)
		}
	}
}

// listProviders returns the name of every provider the gateway has.
func listProviders(ctx context.Context, api adminAPI) ([]string, error) {
	status, data, err := api.do(ctx, http.MethodGet, "/api/providers", nil)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("GET /api/providers: %d %s", status, snippet(data))
	}
	var list struct {
		Providers []struct {
			Name string `json:"name"`
		} `json:"providers"`
	}
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, fmt.Errorf("GET /api/providers: %w", err)
	}
	names := make([]string, 0, len(list.Providers))
	for _, p := range list.Providers {
		if p.Name != "" {
			names = append(names, p.Name)
		}
	}
	return names, nil
}

func describeIdle(seconds int) string {
	if seconds == 0 {
		return "the default"
	}
	return strconv.Itoa(seconds) + "s"
}

// raiseStreamIdleTimeout sets provider's stream idle timeout to floor
// when it is below that. It returns the value it replaced (0 = unset),
// or -1 when it changed nothing: the provider is gone (removed since the
// list was read), or its timeout is floor or more already.
func raiseStreamIdleTimeout(ctx context.Context, api adminAPI, provider string, floor int) (int, error) {
	path := "/api/providers/" + url.PathEscape(provider)
	status, data, err := api.do(ctx, http.MethodGet, path, nil)
	if err != nil {
		return -1, err
	}
	if status == http.StatusNotFound {
		return -1, nil
	}
	if status != http.StatusOK {
		return -1, fmt.Errorf("GET %s: %d %s", path, status, snippet(data))
	}
	// network_config is kept as raw fields and sent back as read, so a
	// setting this code does not know is never dropped.
	var current struct {
		NetworkConfig            map[string]json.RawMessage `json:"network_config"`
		ConcurrencyAndBufferSize json.RawMessage            `json:"concurrency_and_buffer_size"`
		CustomProviderConfig     json.RawMessage            `json:"custom_provider_config"`
	}
	if err := json.Unmarshal(data, &current); err != nil {
		return -1, fmt.Errorf("GET %s: %w", path, err)
	}
	from := 0
	if raw, ok := current.NetworkConfig["stream_idle_timeout_in_seconds"]; ok {
		if err := json.Unmarshal(raw, &from); err != nil {
			return -1, fmt.Errorf("GET %s: stream_idle_timeout_in_seconds: %w", path, err)
		}
	}
	if from >= floor {
		return -1, nil
	}
	nc := current.NetworkConfig
	if nc == nil {
		nc = map[string]json.RawMessage{}
	}
	// Only in answers: the same headers again, as typed values.
	delete(nc, "extra_headers_secret_vars")
	nc["stream_idle_timeout_in_seconds"] = json.RawMessage(strconv.Itoa(floor))
	// The PUT replaces network_config and concurrency_and_buffer_size,
	// and leaves the keys and every block it is not sent as they are.
	body := map[string]any{
		"network_config":              nc,
		"concurrency_and_buffer_size": current.ConcurrencyAndBufferSize,
	}
	// Except a custom provider's custom_provider_config: Bifrost refuses
	// the PUT without it ("cannot be removed after creation"), so it goes
	// back as read. It holds no secret.
	if len(current.CustomProviderConfig) > 0 && string(current.CustomProviderConfig) != "null" {
		body["custom_provider_config"] = current.CustomProviderConfig
	}
	status, data, err = api.do(ctx, http.MethodPut, path, body)
	if err != nil {
		return -1, err
	}
	if status != http.StatusOK {
		return -1, fmt.Errorf("PUT %s: %d %s", path, status, snippet(data))
	}
	return from, nil
}

func snippet(data []byte) string {
	s := strings.TrimSpace(string(data))
	if len(s) > 300 {
		s = s[:300] + "…"
	}
	return s
}
