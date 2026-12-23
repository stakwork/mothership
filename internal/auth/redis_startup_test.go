package auth

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"

	macaroon "github.com/stakwork/mothership/auth/go"
	"github.com/stakwork/mothership/internal/env"
	"github.com/stakwork/mothership/internal/redisclient"
)

// startupClaims is a verified token with a cap, so both pipelines have
// something to ask Redis.
func startupClaims() *macaroon.Claims {
	return &macaroon.Claims{
		UserID: testUserID,
		RunID:  "r_1",
		Nonces: []string{"aaaa000000000000000000000000aaaa"},
		IAT:    time.Now().UTC().Format(time.RFC3339),
		Chain:  []macaroon.ChainLayer{{RunID: "r_1", MaxCostUSD: 1}},
	}
}

func wantRefused(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	if err := CheckRevocations(ctx, startupClaims()); err == nil || err.Code != "revocation_check_unavailable" {
		t.Fatalf("want revocation_check_unavailable, got %+v", err)
	}
	wantCode(t, CheckCaps(ctx, startupClaims(), "", time.Now()), "budget_check_unavailable")
}

func TestRedisInit_AwayAtStartup_RefusesUntilItAnswers(t *testing.T) {
	mr := miniredis.RunT(t)
	t.Setenv(env.RedisURL, "redis://"+mr.Addr()+"/0")
	mr.Close()

	redisclient.Init()
	t.Cleanup(func() { _ = redisclient.Close() })
	wantRefused(t)

	if err := mr.Restart(); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	deadline := time.Now().Add(5 * time.Second)
	for CheckRevocations(ctx, startupClaims()) != nil {
		if time.Now().After(deadline) {
			t.Fatal("the client did not reconnect")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := CheckCaps(ctx, startupClaims(), "", time.Now()); err != nil {
		t.Fatalf("within its cap, got %+v", err)
	}
}

func TestRedisInit_MalformedURL_Refuses(t *testing.T) {
	t.Setenv(env.RedisURL, "redis://:pass%zz@redis:6379/0")
	redisclient.Init()
	t.Cleanup(func() { _ = redisclient.Close() })
	wantRefused(t)
}

func TestRedisInit_Unset_IsObservabilityMode(t *testing.T) {
	t.Setenv(env.RedisURL, "")
	redisclient.Init()
	if redisclient.Client() != nil {
		t.Fatal("no URL should mean no client")
	}
	if err := CheckRevocations(context.Background(), startupClaims()); err != nil {
		t.Fatalf("want no check, got %+v", err)
	}
}
