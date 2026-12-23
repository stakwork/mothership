package auth

import (
	"context"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	baklava "github.com/stakwork/baklava/go"

	macaroon "github.com/stakwork/mothership/auth/go"
	"github.com/stakwork/mothership/internal/pluginctx"
	"github.com/stakwork/mothership/internal/redisclient"
	"github.com/stakwork/mothership/internal/trust"
)

// ─── the samples TypeScript checks too ────────────────────────────────

type baklavaSamples struct {
	Now  int64
	Orgs map[string]struct{ Key string }
	Good []struct {
		Name, Token string
		Says        struct {
			Org, User string
			Layers    []struct {
				Nonce       string
				From, Until int64
				Terms       struct {
					RunID        string `json:"run_id"`
					Agent        string `json:"agent"`
					MaxUSDMicros int64  `json:"max_usd_micros"`
					MaxSteps     int    `json:"max_steps"`
					Realms       map[string]struct {
						MaxUSDMicros int64 `json:"max_usd_micros"`
					} `json:"realms"`
				}
			}
		}
	}
	Refused []struct{ Name, Code, Token string }
}

func readBaklavaSamples(t *testing.T) (baklavaSamples, *trust.Registry) {
	t.Helper()
	b, err := os.ReadFile("../../auth/baklava/samples.json")
	if err != nil {
		t.Fatal(err)
	}
	var s baklavaSamples
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	reg := trust.New()
	for id, org := range s.Orgs {
		if err := reg.Upsert(trust.Org{OrgID: id, Pubkey: org.Key}, trust.SeedSourceAPI); err != nil {
			t.Fatal(err)
		}
	}
	return s, reg
}

// takeTokens sets which formats the gateway takes, for one test.
func takeTokens(t *testing.T, tokens Tokens) {
	t.Helper()
	before := GetConfig()
	cfg := before
	cfg.Tokens = tokens
	SetConfigForTest(cfg)
	t.Cleanup(func() { SetConfigForTest(before) })
}

func TestBaklava_GoodSamples(t *testing.T) {
	takeTokens(t, TokensBaklava)
	samples, reg := readBaklavaSamples(t)
	for _, s := range samples.Good {
		t.Run(s.Name, func(t *testing.T) {
			claims, vErr := Verify(s.Token, reg, time.Unix(samples.Now, 0))
			if vErr != nil {
				t.Fatal(vErr)
			}
			want := &macaroon.Claims{OrgID: s.Says.Org, UserID: s.Says.User}
			grant, end := s.Says.Layers[0].Terms.RunID, s.Says.Layers[0].Until
			for i, l := range s.Says.Layers {
				run := l.Terms.RunID
				if i > 0 {
					run = grant + ":" + run
				}
				layer := macaroon.ChainLayer{
					RunID: run, MaxCostUSD: float64(l.Terms.MaxUSDMicros) / 1e6, MaxSteps: l.Terms.MaxSteps, Exp: rfc3339(l.Until),
				}
				for realm, limit := range l.Terms.Realms {
					if layer.Realms == nil {
						layer.Realms = map[string]macaroon.RealmCap{}
					}
					layer.Realms[realm] = macaroon.RealmCap{MaxCostUSD: float64(limit.MaxUSDMicros) / 1e6}
				}
				want.Chain = append(want.Chain, layer)
				want.Nonces = append(want.Nonces, l.Nonce)
				if l.Terms.Agent != "" {
					want.AgentName = l.Terms.Agent
					want.Lineage = append(want.Lineage, l.Terms.Agent)
				}
				want.RunID, end = run, min(end, l.Until)
			}
			want.IAT, want.Exp = rfc3339(s.Says.Layers[0].From), rfc3339(end)
			want.PermittedRealms = claims.PermittedRealms // for logs only
			for _, l := range claims.Chain {
				if parseRFC3339(l.Exp).IsZero() {
					t.Errorf("nobody can read exp %q", l.Exp)
				}
			}
			if !reflect.DeepEqual(claims, want) {
				t.Errorf("got  %+v\nwant %+v", claims, want)
			}
		})
	}
}

func TestBaklava_RefusedSamples(t *testing.T) {
	takeTokens(t, TokensBoth) // so that nothing is refused only for its format
	samples, reg := readBaklavaSamples(t)
	for _, s := range samples.Refused {
		t.Run(s.Name, func(t *testing.T) {
			claims, vErr := Verify(s.Token, reg, time.Unix(samples.Now, 0))
			if vErr == nil {
				t.Fatalf("let in: %+v", claims)
			}
			if vErr.Code != s.Code || vErr.HTTPStatus != 401 {
				t.Errorf("got %d %s (%s), want 401 %s", vErr.HTTPStatus, vErr.Code, vErr.Message, s.Code)
			}
		})
	}
}

// ─── tokens made here, against Redis ──────────────────────────────────

// delegation is one permission that can be written in either format: the
// org's grant to a person, and the person's to strut.
type delegation struct {
	grantRun, run        string
	grantNonce, runNonce string
	from, until          time.Time
	usdMicros            int64
	realms               map[string]int64
	maxSteps             int
	orgPriv              []byte
}

func aDelegation() delegation {
	now := time.Now().Truncate(time.Second)
	return delegation{
		grantRun: "ua_1", run: "d_1",
		grantNonce: strings.Repeat("a1", 16), runNonce: strings.Repeat("b2", 16),
		from: now.Add(-time.Hour), until: now.Add(60 * 24 * time.Hour),
		usdMicros: 5_000_000,
	}
}

func (d delegation) nonce(hex string) (n baklava.Nonce) {
	copy(n[:], mustHexBytes(hex))
	return n
}

func bk[V any](t *testing.T) func(V, error) V {
	return func(v V, err error) V {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

func (d delegation) baklava(t *testing.T) *baklava.Token {
	t.Helper()
	secret, grant, tok := bk[*baklava.SecretKey](t), bk[*baklava.Grant](t), bk[*baklava.Token](t)
	orgPriv := d.orgPriv
	if orgPriv == nil {
		orgPriv = testOrgPriv()
	}
	org := secret(baklava.NewSecretKey(baklava.Secp256k1, orgPriv))
	person := secret(baklava.NewSecretKey(baklava.Ed25519, testUserPriv()))
	strut := secret(baklava.GenerateKey(baklava.Ed25519))
	terms := map[string]any{"run_id": d.grantRun, "user_id": testUserID, "agents": []any{"strut-agent"}}
	if d.realms != nil {
		terms["realms"] = realmTerms(d.realms)
	}
	first := grant(baklava.FirstLayer(testOrgID, baklavaApp, baklava.Layer{
		Nonce: d.nonce(d.grantNonce), From: d.from.Unix(), Until: d.until.Unix(),
		Holder: baklava.Single(person.Public()), Proof: baklava.Sign, Pass: 15, Terms: terms,
	}))
	first.Add(org.Sign(first.Message()))
	terms = map[string]any{"run_id": d.run, "agent": "strut-agent", "max_usd_micros": d.usdMicros}
	if d.maxSteps > 0 {
		terms["max_steps"] = int64(d.maxSteps)
	}
	second := grant(first.PassOn(baklava.Layer{
		Nonce: d.nonce(d.runNonce), From: d.from.Unix(), Until: d.until.Unix(),
		Holder: baklava.Single(strut.Public()), Proof: baklava.Carry, Pass: 14, Terms: terms,
	}))
	second.Add(person.Sign(second.Message()))
	return tok(baklava.NewToken(second, strut))
}

func realmTerms(realms map[string]int64) map[string]any {
	out := map[string]any{}
	for name, micros := range realms {
		limit := map[string]any{}
		if micros > 0 {
			limit["max_usd_micros"] = micros
		}
		out[name] = limit
	}
	return out
}

func (d delegation) v2(t *testing.T) string {
	t.Helper()
	opts := defaultMacaroonOptions(time.Now())
	opts.grantRunID, opts.runID = d.grantRun, d.run
	opts.uaNonce, opts.invNonce = d.grantNonce, d.runNonce
	opts.uaIAT, opts.invIAT, opts.uaExp, opts.invExp = d.from, d.from, d.until, d.until
	opts.agents, opts.agent = []string{"strut-agent"}, "strut-agent"
	opts.maxCostUSD, opts.maxSteps = float64(d.usdMicros)/1e6, d.maxSteps
	return buildMacaroon(t, opts)
}

func textOf(t *testing.T, token *baklava.Token) string {
	t.Helper()
	return bk[string](t)(token.Text())
}

// passOn is what strut does: one more layer, for eight hours.
func passOn(t *testing.T, token *baklava.Token, terms map[string]any) *baklava.Token {
	t.Helper()
	key := bk[*baklava.SecretKey](t)(baklava.GenerateKey(baklava.Ed25519))
	now := time.Now().Unix()
	return bk[*baklava.Token](t)(token.PassOn(baklava.Layer{
		Nonce: baklava.NewNonce(), From: now, Until: now + 8*3600, Holder: baklava.Single(key.Public()),
		Proof: baklava.Carry, Pass: token.Grant().Last().Pass - 1, Terms: terms,
	}, key))
}

// gateway is a registry, an empty Redis and both formats let in.
func gateway(t *testing.T) {
	t.Helper()
	newMiniRedis(t)
	takeTokens(t, TokensBoth)
	SetTrustRegistry(newTestRegistry(t))
	t.Cleanup(func() { SetTrustRegistry(nil) })
}

// call is one request: the code it was refused with, or "" and what it cost
// is counted.
func call(t *testing.T, token string, usd float64) string {
	t.Helper()
	d := Evaluate(context.Background(), token)
	if d.Err != nil {
		return d.Err.Code
	}
	if d.CapErr != nil {
		return d.CapErr.Code
	}
	if err := accumulate(context.Background(), d.Claims, usd, nil, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	return ""
}

func wantCall(t *testing.T, what, token string, usd float64, want string) {
	t.Helper()
	if got := call(t, token, usd); got != want {
		t.Errorf("%s: got %q, want %q", what, got, want)
	}
}

func TestBaklava_Caps(t *testing.T) {
	gateway(t)
	strut := aDelegation().baklava(t) // $5 in all
	run := func(id string, micros int64) *baklava.Token {
		return passOn(t, strut, map[string]any{"run_id": id, "max_usd_micros": micros})
	}
	one := run("run-1", 2_000_000)
	step := func(agent string) string {
		return textOf(t, passOn(t, one, map[string]any{"run_id": "run-1", "agent": agent, "max_usd_micros": int64(2_000_000)}))
	}
	wantCall(t, "a step", step("a"), 1.5, "")
	wantCall(t, "another step, same run", step("b"), 0.5, "")
	wantCall(t, "the run is spent", step("c"), 0.1, "run_cost_exceeded")
	wantCall(t, "a run that says $100", textOf(t, run("run-2", 100_000_000)), 3, "")
	wantCall(t, "the person's $5 is spent", textOf(t, run("run-3", 100_000_000)), 0.1, "run_cost_exceeded")

	d := aDelegation()
	d.grantRun, d.maxSteps = "ua_2", 2
	steps := textOf(t, d.baklava(t))
	wantCall(t, "call 1", steps, 0, "")
	wantCall(t, "call 2", steps, 0, "")
	wantCall(t, "call 3 of 2", steps, 0, "run_step_exceeded")
}

// A token is a header, so it can be sent again. Each time counts.
func TestBaklava_EachUseCounts(t *testing.T) {
	gateway(t)
	token := textOf(t, aDelegation().baklava(t))
	for i := range 5 {
		if got := call(t, token, 1); got != "" {
			t.Fatalf("call %d: %s", i+1, got)
		}
	}
	wantCall(t, "a sixth dollar of five", token, 1, "run_cost_exceeded")
}

func TestBaklava_Realms(t *testing.T) {
	gateway(t)
	d := aDelegation()
	d.realms = map[string]int64{"here": 1_000_000, "there": 0}
	token := textOf(t, d.baklava(t))
	wantCall(t, "a gateway that is no realm", token, 0, "realm_not_configured")
	setRealm := func(id string) {
		if _, err := getRegistry().SetRealmID(id); err != nil {
			t.Fatal(err)
		}
	}
	setRealm("elsewhere")
	wantCall(t, "another realm", token, 0, "realm_not_permitted")
	setRealm("here")
	wantCall(t, "its realm", token, 1, "")
	wantCall(t, "its realm's dollar is spent", token, 1, "realm_budget_exceeded")
	// A layer cannot give back a realm the one below leaves out.
	setRealm("elsewhere")
	more := passOn(t, d.baklava(t), map[string]any{"run_id": "r", "realms": realmTerms(map[string]int64{"elsewhere": 0})})
	wantCall(t, "a realm added later", textOf(t, more), 0, "realm_not_permitted")
}

func TestBaklava_AgentBudget(t *testing.T) {
	gateway(t)
	cfg := GetConfig()
	cfg.AgentBudgets = map[string]AgentBudget{"strut-agent": {CapUSD: 1, Window: "1d"}}
	SetConfigForTest(cfg)
	strut := aDelegation().baklava(t)
	other := textOf(t, passOn(t, strut, map[string]any{"run_id": "r", "agent": "someone-else"}))
	wantCall(t, "first", other, 1, "")
	wantCall(t, "the budget of the agent above", other, 1, "agent_cost_exceeded")
}

// The whole hook, as a request meets it: refused when enforcing, only logged
// when not.
func TestBaklava_ThroughTheHook(t *testing.T) {
	gateway(t)
	good := textOf(t, aDelegation().baklava(t))
	stolen := aDelegation()
	stolen.orgPriv = mustHexBytes(strings.Repeat("00", 31) + "05")
	bad := textOf(t, stolen.baklava(t))
	for _, enforce := range []bool{true, false} {
		cfg := GetConfig()
		cfg.EnforceMacaroons, cfg.EnforceBudgets = enforce, enforce
		SetConfigForTest(cfg)

		bctx := newBifrostCtx()
		pluginctx.SetRawMacaroon(bctx, good)
		if sc := ApplyToLLMPre(bctx); sc != nil {
			t.Errorf("enforce %t: a good token was refused: %+v", enforce, sc)
		}
		if c := pluginctx.VerifiedClaims(bctx); c == nil || c.UserID != testUserID || c.RunID != "ua_1:d_1" {
			t.Errorf("enforce %t: claims %+v", enforce, c)
		}

		bctx = newBifrostCtx()
		pluginctx.SetRawMacaroon(bctx, bad)
		sc := ApplyToLLMPre(bctx)
		if (sc != nil) != enforce {
			t.Errorf("enforce %t: a stranger's token gave %+v", enforce, sc)
		}
		if sc != nil && (*sc.Error.StatusCode != 401 || *sc.Error.Error.Code != "baklava_bad_signature") {
			t.Errorf("refused with %d %s", *sc.Error.StatusCode, *sc.Error.Error.Code)
		}
		if c := pluginctx.VerifiedClaims(bctx); c != nil {
			t.Errorf("enforce %t: a stranger's claims were kept: %+v", enforce, c)
		}
	}
}

// ─── both formats at once ─────────────────────────────────────────────

// eachFormat runs a test on one delegation written in both formats, with the
// token of a step under it. What is done to one must hold for the other.
func eachFormat(t *testing.T, d delegation, test func(t *testing.T, tokens map[string]string)) {
	t.Helper()
	now := time.Now().UTC()
	under := passOn(t, d.baklava(t), map[string]any{"run_id": "run-1", "agent": "step"})
	test(t, map[string]string{
		"baklava": textOf(t, under),
		"v2": appendBlock(t, d.v2(t), macaroon.Caveats{
			RunID: "run-1", Agent: "step", Nonce: strings.Repeat("cc", 16),
			IAT: now.Format(time.RFC3339), Exp: now.Add(8 * time.Hour).Format(time.RFC3339),
		}),
	})
}

func wantBoth(t *testing.T, what string, tokens map[string]string, want string) {
	t.Helper()
	for format, token := range tokens {
		wantCall(t, what+", "+format, token, 0, want)
	}
}

func TestBaklava_OneBudgetForBothFormats(t *testing.T) {
	gateway(t)
	eachFormat(t, aDelegation(), func(t *testing.T, tokens map[string]string) {
		wantCall(t, "$3 with v2", tokens["v2"], 3, "")
		wantCall(t, "$2 with Baklava", tokens["baklava"], 2, "")
		wantBoth(t, "$5 are spent", tokens, "run_cost_exceeded")
	})
}

func TestBaklava_Revoked(t *testing.T) {
	d := aDelegation()
	for what, nonce := range map[string]string{"the org's layer": d.grantNonce, "the person's": d.runNonce} {
		t.Run(what, func(t *testing.T) {
			gateway(t)
			eachFormat(t, d, func(t *testing.T, tokens map[string]string) {
				wantBoth(t, "before", tokens, "")
				if err := RevokeNonce(context.Background(), nonce, RevocationTTL(d.until, time.Now())); err != nil {
					t.Fatal(err)
				}
				want := map[string]string{d.grantNonce: "user_authorization_revoked", d.runNonce: "macaroon_revoked"}[nonce]
				wantBoth(t, "after", tokens, want)
			})
		})
	}
	t.Run("the last layer alone", func(t *testing.T) {
		gateway(t)
		strut := d.baklava(t)
		one := passOn(t, strut, map[string]any{"run_id": "run-1"})
		two := passOn(t, strut, map[string]any{"run_id": "run-2"})
		if err := RevokeNonce(context.Background(), one.Grant().Last().Nonce.String(), time.Hour); err != nil {
			t.Fatal(err)
		}
		wantCall(t, "revoked", textOf(t, one), 0, "macaroon_revoked")
		wantCall(t, "what is under it", textOf(t, passOn(t, one, map[string]any{"run_id": "run-3"})), 0, "macaroon_revoked")
		wantCall(t, "beside it", textOf(t, two), 0, "")
	})
}

func TestBaklava_UserCutoff(t *testing.T) {
	gateway(t)
	d := aDelegation()
	eachFormat(t, d, func(t *testing.T, tokens map[string]string) {
		cut := func(at time.Time) {
			if err := SetUserRevokeCutoff(context.Background(), testUserID, at); err != nil {
				t.Fatal(err)
			}
		}
		cut(d.from)
		wantBoth(t, "issued that very second", tokens, "")
		cut(d.from.Add(time.Second))
		wantBoth(t, "issued before", tokens, "user_authorization_revoked")
	})
}

func TestBaklava_Killed(t *testing.T) {
	ctx := context.Background()
	for what, kill := range map[string]func() error{
		"the grant": func() error { return KillRun(ctx, "ua_1") },
		"the run":   func() error { return KillRun(ctx, "ua_1:run-1") },
		"the agent": func() error { return KillAgent(ctx, "strut-agent") },
	} {
		t.Run(what, func(t *testing.T) {
			gateway(t)
			eachFormat(t, aDelegation(), func(t *testing.T, tokens map[string]string) {
				if err := kill(); err != nil {
					t.Fatal(err)
				}
				want := "run_killed"
				if what == "the agent" {
					want = "agent_killed"
				}
				wantBoth(t, "killed", tokens, want)
			})
		})
	}
}

// The longest names a token may hold still make a run the routes take.
func TestBaklava_KillsTheLongestID(t *testing.T) {
	gateway(t)
	ctx := context.Background()
	d := aDelegation()
	d.grantRun, d.run = strings.Repeat("g", 256), strings.Repeat("r", 256)
	wantCall(t, "before", textOf(t, d.baklava(t)), 1, "")
	id := d.grantRun + ":" + d.run
	if st, err := GetRunState(ctx, id); err != nil || st.CostUSD != 1 {
		t.Fatalf("state: %+v, %v", st, err)
	}
	if err := KillRun(ctx, id); err != nil {
		t.Fatal(err)
	}
	wantCall(t, "after", textOf(t, d.baklava(t)), 1, "run_killed")
}

// ─── who may do what ──────────────────────────────────────────────────

// A layer's run_id is its signer's word. Naming another person's run does
// not reach its counter.
func TestBaklava_CannotReachAnotherPersonsCounters(t *testing.T) {
	gateway(t)
	mine := aDelegation()
	mine.grantRun = "ua_me"
	for _, run := range []string{"ua_1", "ua_1:d_1"} {
		wantCall(t, run, textOf(t, passOn(t, mine.baklava(t), map[string]any{"run_id": run})), 1, "")
	}
	rdb := redisclient.Client()
	for _, key := range []string{"cost:run:ua_1", "cost:run:ua_1:d_1"} {
		if n, err := rdb.Exists(context.Background(), redisclient.Key(key)).Result(); err != nil || n != 0 {
			t.Errorf("%s was written to (%d, %v)", key, n, err)
		}
	}
}

func TestBaklava_GraceKey(t *testing.T) {
	takeTokens(t, TokensBaklava)
	d := aDelegation()
	old := textOf(t, d.baklava(t))
	d.orgPriv = mustHexBytes(strings.Repeat("00", 31) + "05")
	fresh := textOf(t, d.baklava(t))
	newKey := bk[*baklava.SecretKey](t)(baklava.NewSecretKey(baklava.Secp256k1, d.orgPriv)).Public().Hex()
	for _, c := range []struct {
		graceUntil time.Time
		wantOld    string
	}{
		{time.Now().Add(time.Hour), ""},
		{time.Now().Add(-time.Hour), "baklava_bad_signature"},
	} {
		reg := trust.New()
		if err := reg.Upsert(trust.Org{
			OrgID: testOrgID, Pubkey: newKey,
			GracePubkeys: []string{testOrgPubHex()}, GraceUntil: c.graceUntil.UTC().Format(time.RFC3339),
		}, trust.SeedSourceAPI); err != nil {
			t.Fatal(err)
		}
		if _, err := Verify(fresh, reg, time.Now()); err != nil {
			t.Errorf("new key: %v", err)
		}
		_, err := Verify(old, reg, time.Now())
		if got := codeOf(err); got != c.wantOld {
			t.Errorf("old key, grace until %s: got %q, want %q", c.graceUntil, got, c.wantOld)
		}
	}
}

func codeOf(err *AdapterError) string {
	if err == nil {
		return ""
	}
	return err.Code
}

// ─── which formats are let in ─────────────────────────────────────────

func TestTokens_WhichAreTaken(t *testing.T) {
	reg := newTestRegistry(t)
	d := aDelegation()
	v2, bklv := d.v2(t), textOf(t, d.baklava(t))
	const no = "token_format_not_accepted"
	for _, c := range []struct {
		tokens            Tokens
		wantV2, wantBaklv string
	}{
		{"", "", no}, {TokensV2, "", no}, {TokensBoth, "", ""}, {TokensBaklava, no, ""},
	} {
		takeTokens(t, c.tokens)
		_, err := Verify(v2, reg, time.Now())
		if got := codeOf(err); got != c.wantV2 {
			t.Errorf("%q, v2: got %q, want %q", c.tokens, got, c.wantV2)
		}
		_, err = Verify(bklv, reg, time.Now())
		if got := codeOf(err); got != c.wantBaklv {
			t.Errorf("%q, Baklava: got %q, want %q", c.tokens, got, c.wantBaklv)
		}
	}
	// One is not the other without its first characters, or with them.
	takeTokens(t, TokensBoth)
	for _, token := range []string{strings.TrimPrefix(bklv, baklava.Prefix), baklava.Prefix + v2} {
		if _, err := Verify(token, reg, time.Now()); err == nil {
			t.Error("a token was let in as the other format")
		}
	}
}

func TestTokens_Config(t *testing.T) {
	for _, c := range []struct {
		config          any
		env, wantSource string
		want            Tokens
	}{
		{"", "", "default", TokensV2},
		{"both", "", "config", TokensBoth},
		{"both", "baklava", "env", TokensBaklava},
		{"", " Both ", "env", TokensBoth},
		{"", "baclava", "env-invalid", TokensV2},
		{"both", "all", "env-invalid", TokensBoth},
		{"all", "", "config-invalid", TokensV2},
		{[]string{"both"}, "", "config-invalid", TokensV2},
		{true, "both", "env", TokensBoth},
		{nil, "", "default", TokensV2},
	} {
		t.Setenv("BIFROST_PLUGIN_TOKENS", c.env)
		got, err := parseConfig(map[string]any{"tokens": c.config})
		if err != nil || got.Tokens != c.want || got.TokensSource != c.wantSource {
			t.Errorf("config %v, env %q: %q from %s (%v), want %q from %s",
				c.config, c.env, got.Tokens, got.TokensSource, err, c.want, c.wantSource)
		}
	}
}
